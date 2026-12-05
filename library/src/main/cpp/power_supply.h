#pragma once

#include <jni.h>

#include <string>

namespace andlify {
/**
 * @brief Publishes an ACTION_BATTERY_CHANGED intent as /sys/class/power_supply
 * of the rootfs.
 *
 * Android apps cannot read the host /sys/class/power_supply, so tracees see a
 * "battery" supply and the "ac", "usb" and "wireless" supplies built from the
 * intent extras instead, once this has succeeded for `rootfs`. Until then, or
 * after RemovePowerSupply(), they see the host directory. An attribute whose
 * value the intent does not provide (e.g. capacity without a valid level and
 * scale) has no file, like a sysfs attribute the driver does not support,
 * instead of a file with a made-up value. Files are replaced
 * atomically, so this may be called while tracees are running, but calls for
 * the same rootfs must not run concurrently.
 * @param env JNI environment of the calling thread
 * @param intent the sticky or received ACTION_BATTERY_CHANGED intent
 * @param rootfs the rootfs path passed to StartChroot()
 * @return false if the files cannot be written
 */
bool PublishBatteryIntent(
    JNIEnv* env, jobject intent, const std::string& rootfs);

/**
 * @brief Stops emulating /sys/class/power_supply for `rootfs`, so tracees see
 * the host directory again.
 * @return false if the published files cannot be removed
 */
bool RemovePowerSupply(const std::string& rootfs);
}  // namespace andlify
