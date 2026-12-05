#pragma once

#include <sys/types.h>

#include <cstdint>
#include <deque>
#include <unordered_map>
#include <vector>

namespace andlify {
/**
 * @brief Emulates netlink protocols that the host denies but userland needs to
 * open, over AF_UNIX datagram sockets created in their place.
 *
 * - NETLINK_KOBJECT_UEVENT sockets never receive uevents, as if no device
 *   changed (libudev monitors work, and their users fall back to polling).
 * - NETLINK_GENERIC sockets reach a generic netlink controller that has only
 *   the "nlctrl" family, as if the kernel had no other generic netlink family.
 *
 * The replacement sockets are identified by their inode, so they keep working
 * across threads, fork(), dup() and SCM_RIGHTS within one tracer. Replies are
 * returned by the next recvfrom()/recvmsg() without making the socket readable
 * for poll(), so callers that wait for readiness before reading a reply hang;
 * libnl and libmnl read replies directly. read()/write(), sendmmsg() and
 * recvmmsg() reach the replacement socket itself.
 */
class NetlinkEmulation {
 public:
  /// @brief determines which protocols the host denies; call once in the tracer
  void Probe();

  /**
   * @brief Handles socket() entry.
   * @param args syscall arguments, rewritten to create the replacement socket
   * if the protocol is emulated
   * @param result set to the syscall result if this returns true
   * @param emulated set to true if args were rewritten; the caller must pass
   * the result to FinishSocket()
   * @return true if the syscall must not run and return `result` instead
   */
  bool PrepareSocket(uint64_t* args, int64_t* result, bool* emulated) const;

  /// @brief registers the replacement socket created by a rewritten socket()
  void FinishSocket(pid_t pid, int64_t fd, uint64_t type, uint64_t protocol);

  /**
   * @brief Handles entry of a socket syscall on an emulated socket.
   * @param syscall the syscall number
   * @param args the syscall arguments
   * @param result set to the syscall result if this returns true
   * @return false if the syscall must run on the replacement socket
   */
  bool Emulate(
      pid_t pid, uint64_t syscall, const uint64_t* args, int64_t* result);

 private:
  struct Socket {
    uint64_t                         type     = 0;
    uint64_t                         protocol = 0;
    uint32_t                         port_id  = 0;
    uint32_t                         groups   = 0;
    std::deque<std::vector<uint8_t>> replies;
  };
  // Socket inode numbers are not reused within a boot in practice (sockfs
  // assigns them from a 32-bit counter). Entries of closed sockets are kept,
  // since another process may still hold the socket.
  std::unordered_map<uint64_t, Socket> sockets_;
  bool                                 denied_[32] = {};
  // The kernel also autobinds from -4096 downwards.
  uint32_t next_port_id_ = static_cast<uint32_t>(-4096);

  Socket* Find(pid_t pid, uint64_t fd);
  int64_t Bind(Socket* socket, uint32_t port_id, uint32_t groups);
  int64_t Send(Socket* socket, const std::vector<uint8_t>& message,
      uint32_t dst_port_id, uint32_t dst_groups);
  void    HandleGenericRequest(Socket* socket, const uint8_t* message);
};
}  // namespace andlify
