#include "path_rewrite.h"

#include <unistd.h>

#include <string_view>

namespace {
bool HasDotComponent(const std::string& path) {
  size_t start = 0;
  while (start <= path.size()) {
    const size_t slash = path.find('/', start);
    const size_t end   = slash == std::string::npos ? path.size() : slash;
    const std::string_view component(path.data() + start, end - start);
    if (component == "." || component == "..")
      return true;
    if (slash == std::string::npos)
      break;
    start = slash + 1;
  }
  return false;
}

bool HasPathPrefix(const std::string& path, const std::string& prefix) {
  return path == prefix || path.rfind(prefix + "/", 0) == 0;
}
}  // namespace

std::string NormalizeRootfsPrefix(const std::string& rootfs_path) {
  if (rootfs_path.empty()) {
    return "/";
  }

  std::string normalized = rootfs_path;
  while (normalized.size() > 1 && normalized.back() == '/') {
    normalized.pop_back();
  }
  return normalized;
}

bool IsAbsoluteUnixPath(const std::string& path) {
  return !path.empty() && path[0] == '/';
}

bool IsPassthroughUnixPath(const std::string& path) {
  if (HasDotComponent(path)) {
    // The host kernel would resolve "." and ".." in the host tree, so
    // "/dev/../etc" would escape the rootfs. Such paths must be resolved
    // component by component (see ResolveVirtualSymlinks) before deciding.
    return false;
  }
  if (path == "/dev" || path == "/dev/") {
    // Rewriting this directory avoids Permission Denied on ls /dev.
    return false;
  }
  if (path == "/dev/shm" || path.rfind("/dev/shm/", 0) == 0) {
    // Android does not provide the POSIX shared-memory directory to apps.
    return false;
  }
  // Android external storage is exposed at the same paths as on the host.
  return path.rfind("/dev/", 0) == 0 || path == "/proc" ||
         path.rfind("/proc/", 0) == 0 || path == "/sys" ||
         path.rfind("/sys/", 0) == 0 || path == "/sdcard" ||
         path.rfind("/sdcard/", 0) == 0 || path == "/storage" ||
         path.rfind("/storage/", 0) == 0;
}

std::string RewritePathToRootfs(
    const std::string& normalized_rootfs, const std::string& original_path) {
  if (!IsAbsoluteUnixPath(original_path)) {
    return original_path;
  }

  if (normalized_rootfs == "/") {
    return original_path;
  }

  if (original_path == "/") {
    return normalized_rootfs;
  }

  if (original_path == kInotifyMaxUserWatchesPath) {
    return normalized_rootfs + kInotifyMaxUserWatchesBackingPath;
  }
  if (original_path == kOverflowUidPath) {
    return normalized_rootfs + kOverflowUidBackingPath;
  }
  if (original_path == kHostnamePath) {
    return normalized_rootfs + kHostnameBackingPath;
  }
  if (original_path == kOverflowGidPath) {
    return normalized_rootfs + kOverflowGidBackingPath;
  }

  if (HasPathPrefix(original_path, kPowerSupplyPath)) {
    const std::string backing = normalized_rootfs + kPowerSupplyBackingSuffix;
    // Without a published battery, the host directory stays visible.
    if (access(backing.c_str(), F_OK) == 0) {
      return backing + original_path.substr(sizeof(kPowerSupplyPath) - 1);
    }
  }

  if (original_path == normalized_rootfs ||
      original_path.rfind(normalized_rootfs + "/", 0) == 0) {
    return original_path;
  }

  if (IsPassthroughUnixPath(original_path)) {
    return original_path;
  }

  return normalized_rootfs + original_path;
}

bool MapPowerSupplyBackingPath(const std::string& normalized_rootfs,
    const std::string& real_path, std::string* virtual_path) {
  const std::string backing = normalized_rootfs + kPowerSupplyBackingSuffix;
  if (!HasPathPrefix(real_path, backing)) {
    return false;
  }
  *virtual_path = kPowerSupplyPath + real_path.substr(backing.size());
  return true;
}

std::string BuildRealPathInRootfs(
    const std::string& rootfs_path, const std::string& command_path_in_rootfs) {
  const std::string normalized_rootfs = NormalizeRootfsPrefix(rootfs_path);
  if (command_path_in_rootfs.empty()) {
    return normalized_rootfs;
  }

  if (IsAbsoluteUnixPath(command_path_in_rootfs)) {
    return RewritePathToRootfs(normalized_rootfs, command_path_in_rootfs);
  }

  if (normalized_rootfs == "/") {
    return "/" + command_path_in_rootfs;
  }
  return normalized_rootfs + "/" + command_path_in_rootfs;
}
