package com.andlify.library

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.util.Log

/**
 * Exposes the battery state to the rootfs as /sys/class/power_supply, which Android apps cannot
 * read from the host, by monitoring [Intent.ACTION_BATTERY_CHANGED].
 *
 * This is optional: without a monitor, the rootfs sees the host /sys/class/power_supply. The
 * battery state is published as soon as the monitor is created, and environments started before
 * or after that see it. Create at most one monitor for each rootfs, and create and close it on the
 * main thread, where the battery changes are received.
 */
class BatteryMonitor(context: Context, val rootfsPath: String) : AutoCloseable {
    companion object {
        private const val TAG = "andlify-battery"
    }

    private val context = context.applicationContext
    private var isClosed = false

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (isClosed) {
                return
            }
            if (!ChrootNative.publish_battery_intent(rootfsPath, intent)) {
                Log.w(TAG, "Failed to publish battery state to $rootfsPath")
            }
        }
    }

    init {
        // ACTION_BATTERY_CHANGED is sticky, so the current state is received immediately
        this.context.registerReceiver(receiver, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    }

    /** Stops monitoring, and the rootfs sees the host /sys/class/power_supply again. */
    override fun close() {
        if (isClosed) {
            return
        }
        isClosed = true
        context.unregisterReceiver(receiver)
        if (!ChrootNative.remove_power_supply(rootfsPath)) {
            Log.w(TAG, "Failed to remove battery state from $rootfsPath")
        }
    }
}
