package com.andlify.library

import android.content.Intent

object ChrootNative {
    init {
        System.loadLibrary("andlify_chroot")
    }

    external fun is_rootfs_extracted(extractDstPath: String): Boolean

    external fun extract_rootfs(archivePath: String, extractDstPath: String): Boolean

    external fun set_file_owner(
        rootfsPath: String,
        pathInRootfs: String,
        uid: Int,
        gid: Int,
        mode: Int,
    ): Boolean

    external fun start_chroot(
        extractDstPath: String,
        commandPathInRootfs: String,
        stdinFd: Int,
        stdoutFd: Int,
        stderrFd: Int,
        uid: Int = 1000,
        gid: Int = 1000,
    ): Int

    external fun start_chroot_func(
        extractDstPath: String,
        func: Runnable,
        stdinFd: Int,
        stdoutFd: Int,
        stderrFd: Int,
        uid: Int = 1000,
        gid: Int = 1000,
    ): Int

    external fun stop_chroot(pid: Int)

    /**
     * Publishes an [Intent.ACTION_BATTERY_CHANGED] intent as /sys/class/power_supply of the
     * rootfs, which Android apps cannot read from the host. Prefer [BatteryMonitor], which calls
     * this for every battery change. Calls for the same rootfs must not run concurrently.
     */
    external fun publish_battery_intent(rootfsPath: String, intent: Intent): Boolean

    /** Stops emulating /sys/class/power_supply, so the rootfs sees the host directory again. */
    external fun remove_power_supply(rootfsPath: String): Boolean
}
