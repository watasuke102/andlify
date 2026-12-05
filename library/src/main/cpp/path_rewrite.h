#pragma once

#include <string>

inline constexpr char kInotifyMaxUserWatchesPath[] =
    "/proc/sys/fs/inotify/max_user_watches";
inline constexpr char kInotifyMaxUserWatchesBackingPath[] =
    "/tmp/.andlify-inotify-max-user-watches";
inline constexpr char kOverflowUidPath[] = "/proc/sys/kernel/overflowuid";
inline constexpr char kOverflowUidBackingPath[] =
    "/tmp/.andlify-kernel-overflowuid";
inline constexpr char kOverflowGidPath[] = "/proc/sys/kernel/overflowgid";
inline constexpr char kOverflowGidBackingPath[] =
    "/tmp/.andlify-kernel-overflowgid";

inline constexpr char kHostnamePath[]        = "/proc/sys/kernel/hostname";
inline constexpr char kHostnameBackingPath[] = "/tmp/.andlify-kernel-hostname";

// Stand-ins for /proc/<pid>/ns/<type> when the kernel lacks that namespace.
inline constexpr char kNamespaceFileBackingPath[] = "/tmp/.andlify-namespace";
inline constexpr char kNamespaceLinkBackingPrefix[] =
    "/tmp/.andlify-namespace-";

// Emulated while the directory named by appending kPowerSupplyBackingSuffix to
// the canonical rootfs path exists (see power_supply.h). It is beside the
// rootfs like the ownership database, so the atomic replacement of its files
// does not record ownership for every new inode.
inline constexpr char kPowerSupplyPath[]          = "/sys/class/power_supply";
inline constexpr char kPowerSupplyBackingSuffix[] = ".andlify-power-supply";

std::string NormalizeRootfsPrefix(const std::string& rootfs_path);
bool        IsAbsoluteUnixPath(const std::string& path);
bool        IsPassthroughUnixPath(const std::string& path);
std::string RewritePathToRootfs(
    const std::string& normalized_rootfs, const std::string& original_path);
// Maps a host path in the power supply backing directory to the path seen by
// tracees. Returns false for other host paths.
bool        MapPowerSupplyBackingPath(const std::string& normalized_rootfs,
    const std::string& real_path, std::string* virtual_path);
std::string BuildRealPathInRootfs(
    const std::string& rootfs_path, const std::string& command_path_in_rootfs);
