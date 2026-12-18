package com.sessionarmor.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import com.wireguard.android.backend.Backend
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config

class SessionArmorVpnService : VpnService(), Tunnel {
    private lateinit var backend: Backend

    override fun onCreate() {
        super.onCreate()
        backend = GoBackend(this)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val configText = CredentialStore.preferences(this).getString("wireguard_config", null)
        if (configText.isNullOrBlank()) {
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(1001, notification())
        try {
            val config = Config.parse(configText.byteInputStream())
            backend.setState(this, Tunnel.State.UP, config)
        } catch (error: Exception) {
            stopSelf()
        }
        return START_REDELIVER_INTENT
    }

    override fun onRevoke() {
        try { backend.setState(this, Tunnel.State.DOWN, null) } catch (_: Exception) {}
        CredentialStore.preferences(this).edit().putBoolean("vpn_enabled", false).apply()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        try { backend.setState(this, Tunnel.State.DOWN, null) } catch (_: Exception) {}
        super.onDestroy()
    }

    override fun getName() = "SessionArmor"

    override fun onStateChange(newState: Tunnel.State) {}

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel("sessionarmor_vpn", "SessionArmor protection",
                NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun notification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            Notification.Builder(this, "sessionarmor_vpn")
        else Notification.Builder(this)
        return builder.setContentTitle("SessionArmor protection")
            .setContentText("Device-wide tunnel service is active")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()
    }
}
