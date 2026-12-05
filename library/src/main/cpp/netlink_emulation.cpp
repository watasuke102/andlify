#include "netlink_emulation.h"

#include <android/log.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <string_view>

#include "ptrace_memory.h"

namespace andlify {
namespace {
constexpr const char* kLogTag = "andlify-netlink";

constexpr uint64_t kSysBind        = 200;
constexpr uint64_t kSysConnect     = 203;
constexpr uint64_t kSysGetsockname = 204;
constexpr uint64_t kSysGetpeername = 205;
constexpr uint64_t kSysSendto      = 206;
constexpr uint64_t kSysRecvfrom    = 207;
constexpr uint64_t kSysSetsockopt  = 208;
constexpr uint64_t kSysGetsockopt  = 209;
constexpr uint64_t kSysSendmsg     = 211;
constexpr uint64_t kSysRecvmsg     = 212;

constexpr int      kSolNetlink     = 270;
constexpr uint64_t kSockTypeMask   = 0xf;
// Larger requests than any generic netlink controller request are refused
// instead of being copied from the tracee.
constexpr size_t   kMaxMessageSize = 1 << 20;
constexpr size_t   kMaxIovecCount  = 1024;  // UIO_MAXIOV
constexpr uint32_t kMaxGroup       = 32;
#ifndef NLM_F_CAPPED
constexpr uint16_t NLM_F_CAPPED = 0x100;
#endif
// The generic netlink controller's own version (genl_ctrl in the kernel).
constexpr uint8_t kControlVersion = 2;
constexpr char    kControlName[]  = "nlctrl";

constexpr uint64_t kEmulatedProtocols[] = {
    NETLINK_KOBJECT_UEVENT, NETLINK_GENERIC};

class MessageBuilder {
 public:
  MessageBuilder(uint16_t type, uint16_t flags, uint32_t seq, uint32_t port_id)
      : data_(NLMSG_HDRLEN) {
    const nlmsghdr header{0, type, flags, seq, port_id};
    std::memcpy(data_.data(), &header, sizeof(header));
  }

  void Append(const void* data, size_t size) {
    const auto* bytes = static_cast<const uint8_t*>(data);
    data_.insert(data_.end(), bytes, bytes + size);
    data_.resize(NLMSG_ALIGN(data_.size()));
  }

  void Attribute(uint16_t type, const void* data, size_t size) {
    const nlattr attribute{static_cast<uint16_t>(NLA_HDRLEN + size), type};
    Append(&attribute, sizeof(attribute));
    Append(data, size);
  }

  std::vector<uint8_t> Finish() {
    const auto length = static_cast<uint32_t>(data_.size());
    std::memcpy(
        data_.data() + offsetof(nlmsghdr, nlmsg_len), &length, sizeof(length));
    return std::move(data_);
  }

 private:
  std::vector<uint8_t> data_;
};

// NLMSG_ERROR for `request`, which is an acknowledgement if `error` is 0.
std::vector<uint8_t> ErrorMessage(
    int error, const uint8_t* request, uint32_t port_id) {
  nlmsghdr header{};
  std::memcpy(&header, request, sizeof(header));
  // Like the kernel, acknowledgements carry only the request header.
  MessageBuilder message(
      NLMSG_ERROR, error ? 0 : NLM_F_CAPPED, header.nlmsg_seq, port_id);
  const int32_t code = -error;
  message.Append(&code, sizeof(code));
  message.Append(request, error ? header.nlmsg_len : sizeof(header));
  return message.Finish();
}

std::vector<uint8_t> ControlFamilyMessage(
    uint32_t seq, uint32_t port_id, uint16_t flags) {
  MessageBuilder   message(GENL_ID_CTRL, flags, seq, port_id);
  const genlmsghdr header{CTRL_CMD_NEWFAMILY, kControlVersion, 0};
  message.Append(&header, sizeof(header));
  const uint16_t id = GENL_ID_CTRL;
  message.Attribute(CTRL_ATTR_FAMILY_ID, &id, sizeof(id));
  message.Attribute(CTRL_ATTR_FAMILY_NAME, kControlName, sizeof(kControlName));
  const uint32_t version = kControlVersion;
  const uint32_t hdrsize = 0;
  const uint32_t maxattr = CTRL_ATTR_MAX;
  message.Attribute(CTRL_ATTR_VERSION, &version, sizeof(version));
  message.Attribute(CTRL_ATTR_HDRSIZE, &hdrsize, sizeof(hdrsize));
  message.Attribute(CTRL_ATTR_MAXATTR, &maxattr, sizeof(maxattr));
  return message.Finish();
}

std::vector<uint8_t> DoneMessage(uint32_t seq, uint32_t port_id) {
  MessageBuilder message(NLMSG_DONE, NLM_F_MULTI, seq, port_id);
  const int32_t  status = 0;
  message.Append(&status, sizeof(status));
  return message.Finish();
}

// Handles CTRL_CMD_GETFAMILY for one family: returns 0 if the request names
// the controller itself, or the error the kernel returns.
int FindFamily(const uint8_t* message, uint32_t length) {
  bool             has_id   = false;
  bool             has_name = false;
  uint16_t         id       = 0;
  std::string_view name;
  size_t           offset = NLMSG_HDRLEN + GENL_HDRLEN;
  while (length - offset >= NLA_HDRLEN) {
    nlattr attribute{};
    std::memcpy(&attribute, message + offset, sizeof(attribute));
    if (attribute.nla_len < NLA_HDRLEN || attribute.nla_len > length - offset) {
      break;
    }
    const auto* data =
        reinterpret_cast<const char*>(message + offset) + NLA_HDRLEN;
    const size_t size = attribute.nla_len - NLA_HDRLEN;
    switch (attribute.nla_type & NLA_TYPE_MASK) {
      case CTRL_ATTR_FAMILY_ID:
        if (size >= sizeof(id)) {
          std::memcpy(&id, data, sizeof(id));
          has_id = true;
        }
        break;
      case CTRL_ATTR_FAMILY_NAME:
        // Like the NLA_NUL_STRING policy of the kernel, the name must end
        // within GENL_NAMSIZ bytes.
        if (std::memchr(data, '\0', std::min<size_t>(size, GENL_NAMSIZ)) ==
            nullptr) {
          return EINVAL;
        }
        name     = std::string_view(data);
        has_name = true;
        break;
      default:
        break;
    }
    offset += std::min<size_t>(NLA_ALIGN(attribute.nla_len), length - offset);
  }
  if (!has_id && !has_name) {
    return EINVAL;
  }
  // Like the kernel, the name takes precedence over the ID.
  return (has_name ? name == kControlName : id == GENL_ID_CTRL) ? 0 : ENOENT;
}

bool InodeOf(pid_t pid, uint64_t fd, uint64_t* inode) {
  if (fd > INT_MAX) {
    return false;
  }
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/fd/%d", pid, static_cast<int>(fd));
  char          target[64];
  const ssize_t length = readlink(path, target, sizeof(target) - 1);
  if (length <= 0) {
    return false;
  }
  target[length]                    = '\0';
  constexpr std::string_view prefix = "socket:[";
  if (std::string_view(target).rfind(prefix, 0) != 0) {
    return false;
  }
  char* end = nullptr;
  *inode    = strtoull(target + prefix.size(), &end, 10);
  return end != nullptr && *end == ']';
}

int64_t ReadAddress(
    pid_t pid, uint64_t address, uint64_t length, sockaddr_nl* out) {
  if (length < sizeof(*out)) {
    return -EINVAL;
  }
  if (!ReadTraceeMemory(pid, address, out, sizeof(*out))) {
    return -EFAULT;
  }
  return out->nl_family == AF_NETLINK ? 0 : -EINVAL;
}

// Writes an address like getsockname(): truncated to the caller's buffer, with
// the full length stored in *length_address.
int64_t WriteAddress(pid_t pid, uint64_t address, uint64_t length_address,
    uint32_t port_id, uint32_t groups) {
  socklen_t length = 0;
  if (!ReadTraceeMemory(pid, length_address, &length, sizeof(length))) {
    return -EFAULT;
  }
  sockaddr_nl value{};
  value.nl_family      = AF_NETLINK;
  value.nl_pid         = port_id;
  value.nl_groups      = groups;
  const size_t    size = std::min<size_t>(length, sizeof(value));
  const socklen_t full = sizeof(value);
  if ((size > 0 && !WriteTraceeMemory(pid, address, &value, size)) ||
      !WriteTraceeMemory(pid, length_address, &full, sizeof(full))) {
    return -EFAULT;
  }
  return 0;
}

int64_t WriteIntOption(
    pid_t pid, uint64_t address, uint64_t length_address, int value) {
  socklen_t length = 0;
  if (!ReadTraceeMemory(pid, length_address, &length, sizeof(length))) {
    return -EFAULT;
  }
  if (length < sizeof(value)) {
    return -EINVAL;
  }
  const socklen_t written = sizeof(value);
  if (!WriteTraceeMemory(pid, address, &value, sizeof(value)) ||
      !WriteTraceeMemory(pid, length_address, &written, sizeof(written))) {
    return -EFAULT;
  }
  return 0;
}

bool ReadIovecs(
    pid_t pid, uint64_t address, size_t count, std::vector<iovec>* iovecs) {
  iovecs->resize(count);
  return count == 0 ||
         ReadTraceeMemory(pid, address, iovecs->data(), count * sizeof(iovec));
}
}  // namespace

void NetlinkEmulation::Probe() {
  for (const uint64_t protocol : kEmulatedProtocols) {
    const int fd =
        socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, static_cast<int>(protocol));
    if (fd >= 0) {
      close(fd);
      continue;
    }
    denied_[protocol] = errno == EACCES;
    if (denied_[protocol]) {
      __android_log_print(ANDROID_LOG_INFO, kLogTag,
          "emulating netlink protocol %llu denied by the host",
          static_cast<unsigned long long>(protocol));
    }
  }
}

bool NetlinkEmulation::PrepareSocket(
    uint64_t* args, int64_t* result, bool* emulated) const {
  *emulated               = false;
  const uint64_t protocol = args[2];
  if (args[0] != AF_NETLINK || protocol >= std::size(denied_) ||
      !denied_[protocol]) {
    return false;
  }
  const uint64_t type = args[1] & kSockTypeMask;
  if (type != SOCK_RAW && type != SOCK_DGRAM) {
    *result = -ESOCKTNOSUPPORT;
    return true;
  }
  args[0]   = AF_UNIX;
  args[1]   = (args[1] & ~kSockTypeMask) | SOCK_DGRAM;
  args[2]   = 0;
  *emulated = true;
  return false;
}

void NetlinkEmulation::FinishSocket(
    pid_t pid, int64_t fd, uint64_t type, uint64_t protocol) {
  uint64_t inode = 0;
  if (fd < 0) {
    return;
  }
  if (!InodeOf(pid, static_cast<uint64_t>(fd), &inode)) {
    __android_log_print(ANDROID_LOG_WARN, kLogTag,
        "Failed to identify netlink replacement socket pid=%d fd=%lld", pid,
        static_cast<long long>(fd));
    return;
  }
  Socket socket;
  socket.type     = type & kSockTypeMask;
  socket.protocol = protocol;
  sockets_[inode] = std::move(socket);
}

NetlinkEmulation::Socket* NetlinkEmulation::Find(pid_t pid, uint64_t fd) {
  uint64_t inode = 0;
  if (sockets_.empty() || !InodeOf(pid, fd, &inode)) {
    return nullptr;
  }
  const auto found = sockets_.find(inode);
  return found != sockets_.end() ? &found->second : nullptr;
}

int64_t NetlinkEmulation::Bind(
    Socket* socket, uint32_t port_id, uint32_t groups) {
  if (port_id == 0) {
    port_id = socket->port_id;
  }
  if (socket->port_id != 0 && port_id != socket->port_id) {
    return -EINVAL;
  }
  if (port_id == 0) {
    // Port IDs of the replacement sockets are distinct from each other.
    port_id = next_port_id_--;
  } else if (socket->port_id == 0 &&
             std::any_of(
                 sockets_.begin(), sockets_.end(), [&](const auto& entry) {
                   return entry.second.port_id == port_id;
                 })) {
    return -EADDRINUSE;
  }
  socket->port_id = port_id;
  socket->groups  = groups;
  return 0;
}

int64_t NetlinkEmulation::Send(Socket* socket,
    const std::vector<uint8_t>& message, uint32_t dst_port_id,
    uint32_t dst_groups) {
  // Only the kernel is reachable: other processes do not share the emulation,
  // and multicast sending requires CAP_NET_ADMIN.
  if (dst_groups != 0) {
    return -EPERM;
  }
  if (dst_port_id != 0) {
    return -ECONNREFUSED;
  }
  if (socket->port_id == 0) {
    Bind(socket, 0, socket->groups);
  }
  // The kernel has no uevent requests that unprivileged senders may make.
  if (socket->protocol == NETLINK_GENERIC) {
    size_t offset = 0;
    while (message.size() - offset >= sizeof(nlmsghdr)) {
      nlmsghdr header{};
      std::memcpy(&header, message.data() + offset, sizeof(header));
      if (header.nlmsg_len < sizeof(header) ||
          header.nlmsg_len > message.size() - offset) {
        break;
      }
      HandleGenericRequest(socket, message.data() + offset);
      offset += std::min<size_t>(
          NLMSG_ALIGN(header.nlmsg_len), message.size() - offset);
    }
  }
  return static_cast<int64_t>(message.size());
}

void NetlinkEmulation::HandleGenericRequest(
    Socket* socket, const uint8_t* message) {
  nlmsghdr request{};
  std::memcpy(&request, message, sizeof(request));
  // The kernel ignores messages that are not requests, and control messages.
  if (!(request.nlmsg_flags & NLM_F_REQUEST) ||
      request.nlmsg_type < NLMSG_MIN_TYPE) {
    return;
  }
  const uint32_t port_id = socket->port_id;
  int            error   = 0;
  genlmsghdr     header{};
  if (request.nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
    std::memcpy(&header, message + NLMSG_HDRLEN, sizeof(header));
  }
  if (request.nlmsg_type != GENL_ID_CTRL) {
    error = ENOENT;
  } else if (request.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
    error = EINVAL;
  } else if (header.cmd != CTRL_CMD_GETFAMILY) {
    error = EOPNOTSUPP;
  } else if ((request.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP) {
    // The kernel does not acknowledge dumps.
    socket->replies.push_back(
        ControlFamilyMessage(request.nlmsg_seq, port_id, NLM_F_MULTI));
    socket->replies.push_back(DoneMessage(request.nlmsg_seq, port_id));
    return;
  } else {
    error = FindFamily(message, request.nlmsg_len);
    if (error == 0) {
      socket->replies.push_back(
          ControlFamilyMessage(request.nlmsg_seq, port_id, 0));
    }
  }
  if (error != 0 || (request.nlmsg_flags & NLM_F_ACK)) {
    socket->replies.push_back(ErrorMessage(error, message, port_id));
  }
}

bool NetlinkEmulation::Emulate(
    pid_t pid, uint64_t syscall, const uint64_t* args, int64_t* result) {
  switch (syscall) {
    case kSysBind:
    case kSysConnect:
    case kSysGetsockname:
    case kSysGetpeername:
    case kSysSendto:
    case kSysRecvfrom:
    case kSysSetsockopt:
    case kSysGetsockopt:
    case kSysSendmsg:
    case kSysRecvmsg:
      break;
    default:
      return false;
  }
  Socket* socket = Find(pid, args[0]);
  if (socket == nullptr) {
    return false;
  }

  switch (syscall) {
    case kSysBind: {
      sockaddr_nl address{};
      *result = ReadAddress(pid, args[1], args[2], &address);
      if (*result == 0) {
        *result = Bind(socket, address.nl_pid, address.nl_groups);
      }
      return true;
    }
    case kSysConnect: {
      sa_family_t family = AF_UNSPEC;
      if (args[2] < sizeof(family) ||
          !ReadTraceeMemory(pid, args[1], &family, sizeof(family))) {
        *result = args[2] < sizeof(family) ? -EINVAL : -EFAULT;
        return true;
      }
      sockaddr_nl address{};
      if (family != AF_UNSPEC) {
        *result = ReadAddress(pid, args[1], args[2], &address);
        if (*result != 0) {
          return true;
        }
      }
      // Sending fails for any destination but the kernel, as in Send().
      if (address.nl_pid != 0 || address.nl_groups != 0) {
        *result = address.nl_groups != 0 ? -EPERM : -ECONNREFUSED;
        return true;
      }
      *result = socket->port_id == 0 ? Bind(socket, 0, socket->groups) : 0;
      return true;
    }
    case kSysGetsockname:
      *result =
          WriteAddress(pid, args[1], args[2], socket->port_id, socket->groups);
      return true;
    case kSysGetpeername:
      *result = WriteAddress(pid, args[1], args[2], 0, 0);
      return true;
    case kSysSetsockopt: {
      if (args[1] == SOL_SOCKET) {
        // Socket-level options apply to the replacement socket as they are.
        return false;
      }
      if (args[1] != kSolNetlink) {
        *result = -ENOPROTOOPT;
        return true;
      }
      int value = 0;
      if (args[4] < sizeof(value) ||
          !ReadTraceeMemory(pid, args[3], &value, sizeof(value))) {
        *result = args[4] < sizeof(value) ? -EINVAL : -EFAULT;
        return true;
      }
      *result = 0;
      if (args[2] == NETLINK_ADD_MEMBERSHIP ||
          args[2] == NETLINK_DROP_MEMBERSHIP) {
        if (value <= 0 || static_cast<uint32_t>(value) > kMaxGroup) {
          *result = -EINVAL;
        } else if (args[2] == NETLINK_ADD_MEMBERSHIP) {
          socket->groups |= 1U << (value - 1);
        } else {
          socket->groups &= ~(1U << (value - 1));
        }
      }
      return true;
    }
    case kSysGetsockopt:
      if (args[1] == SOL_SOCKET) {
        switch (args[2]) {
          case SO_TYPE:
            *result = WriteIntOption(
                pid, args[3], args[4], static_cast<int>(socket->type));
            return true;
          case SO_PROTOCOL:
            *result = WriteIntOption(
                pid, args[3], args[4], static_cast<int>(socket->protocol));
            return true;
          case SO_DOMAIN:
            *result = WriteIntOption(pid, args[3], args[4], AF_NETLINK);
            return true;
          default:
            return false;
        }
      }
      if (args[1] != kSolNetlink) {
        *result = -ENOPROTOOPT;
        return true;
      }
      // Other options are flags that the emulation reports as disabled.
      *result = WriteIntOption(pid, args[3], args[4],
          args[2] == NETLINK_LIST_MEMBERSHIPS ?
              static_cast<int>(socket->groups) :
              0);
      return true;
    case kSysSendto:
    case kSysSendmsg: {
      const bool         is_sendmsg = syscall == kSysSendmsg;
      msghdr             header{};
      uint64_t           address        = args[4];
      uint64_t           address_length = args[5];
      std::vector<iovec> iovecs;
      if (is_sendmsg) {
        if (!ReadTraceeMemory(pid, args[1], &header, sizeof(header))) {
          *result = -EFAULT;
          return true;
        }
        if (header.msg_iovlen > kMaxIovecCount) {
          *result = -EMSGSIZE;
          return true;
        }
        if (!ReadIovecs(pid, reinterpret_cast<uint64_t>(header.msg_iov),
                header.msg_iovlen, &iovecs)) {
          *result = -EFAULT;
          return true;
        }
        address        = reinterpret_cast<uint64_t>(header.msg_name);
        address_length = header.msg_namelen;
      } else {
        iovecs.push_back(
            {reinterpret_cast<void*>(args[1]), static_cast<size_t>(args[2])});
      }
      size_t total = 0;
      for (const iovec& entry : iovecs) {
        if (entry.iov_len > kMaxMessageSize - total) {
          *result = -EMSGSIZE;
          return true;
        }
        total += entry.iov_len;
      }
      std::vector<uint8_t> message(total);
      size_t               offset = 0;
      for (const iovec& entry : iovecs) {
        if (entry.iov_len > 0 &&
            !ReadTraceeMemory(pid, reinterpret_cast<uint64_t>(entry.iov_base),
                message.data() + offset, entry.iov_len)) {
          *result = -EFAULT;
          return true;
        }
        offset += entry.iov_len;
      }
      sockaddr_nl destination{};
      if (address != 0) {
        *result = ReadAddress(pid, address, address_length, &destination);
        if (*result != 0) {
          return true;
        }
      }
      *result =
          Send(socket, message, destination.nl_pid, destination.nl_groups);
      return true;
    }
    case kSysRecvfrom:
    case kSysRecvmsg: {
      const uint64_t flags = args[syscall == kSysRecvmsg ? 2 : 3];
      // Without replies, the replacement socket blocks or fails with EAGAIN
      // like an idle netlink socket, and it has no error queue either.
      if (socket->replies.empty() || (flags & MSG_ERRQUEUE)) {
        return false;
      }
      const std::vector<uint8_t>& reply = socket->replies.front();
      msghdr                      header{};
      std::vector<iovec>          iovecs;
      uint64_t                    address        = args[4];
      uint64_t                    length_address = args[5];
      if (syscall == kSysRecvmsg) {
        if (!ReadTraceeMemory(pid, args[1], &header, sizeof(header)) ||
            header.msg_iovlen > kMaxIovecCount ||
            !ReadIovecs(pid, reinterpret_cast<uint64_t>(header.msg_iov),
                header.msg_iovlen, &iovecs)) {
          *result = header.msg_iovlen > kMaxIovecCount ? -EMSGSIZE : -EFAULT;
          return true;
        }
      } else {
        iovecs.push_back(
            {reinterpret_cast<void*>(args[1]), static_cast<size_t>(args[2])});
      }
      size_t copied = 0;
      for (const iovec& entry : iovecs) {
        const size_t size = std::min(entry.iov_len, reply.size() - copied);
        if (size > 0 &&
            !WriteTraceeMemory(pid, reinterpret_cast<uint64_t>(entry.iov_base),
                reply.data() + copied, size)) {
          *result = -EFAULT;
          return true;
        }
        copied += size;
      }
      // Replies come from the kernel, whose port ID is 0.
      if (syscall == kSysRecvmsg) {
        sockaddr_nl sender{};
        sender.nl_family = AF_NETLINK;
        const size_t name_size =
            std::min<size_t>(header.msg_namelen, sizeof(sender));
        if (header.msg_name != nullptr && name_size > 0 &&
            !WriteTraceeMemory(pid, reinterpret_cast<uint64_t>(header.msg_name),
                &sender, name_size)) {
          *result = -EFAULT;
          return true;
        }
        const socklen_t name_length    = sizeof(sender);
        const size_t    control_length = 0;
        const int       message_flags  = copied < reply.size() ? MSG_TRUNC : 0;
        if (!WriteTraceeMemory(pid, args[1] + offsetof(msghdr, msg_namelen),
                &name_length, sizeof(name_length)) ||
            !WriteTraceeMemory(pid, args[1] + offsetof(msghdr, msg_controllen),
                &control_length, sizeof(control_length)) ||
            !WriteTraceeMemory(pid, args[1] + offsetof(msghdr, msg_flags),
                &message_flags, sizeof(message_flags))) {
          *result = -EFAULT;
          return true;
        }
      } else if (address != 0 && length_address != 0) {
        *result = WriteAddress(pid, address, length_address, 0, 0);
        if (*result != 0) {
          return true;
        }
      }
      *result =
          static_cast<int64_t>((flags & MSG_TRUNC) ? reply.size() : copied);
      if (!(flags & MSG_PEEK)) {
        socket->replies.pop_front();
      }
      return true;
    }
    default:
      return false;
  }
}
}  // namespace andlify
