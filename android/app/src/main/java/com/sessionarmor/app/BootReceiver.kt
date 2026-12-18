package com.sessionarmor.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        // Android Always-on policy is handled by Android; only reconnect when the user
        // already granted VPN permission and explicitly enabled protection.
        val preferences = CredentialStore.preferences(context)
        if (preferences.getBoolean("vpn_enabled", false)) {
            context.startForegroundService(Intent(context, SessionArmorVpnService::class.java))
        }
    }
}
