package com.sessionarmor.app

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.wireguard.crypto.KeyPair
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory

class MainActivity : AppCompatActivity() {
    private val vpnRequest = 4101
    private lateinit var api: SessionArmorApi

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        api = Retrofit.Builder()
            .baseUrl(BuildConfig.API_BASE_URL)
            .client(OkHttpClient.Builder().build())
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(SessionArmorApi::class.java)

        findViewById<Button>(R.id.login).setOnClickListener { login() }
        findViewById<Button>(R.id.register).setOnClickListener { register() }
        findViewById<Button>(R.id.pair).setOnClickListener { pair() }
        findViewById<Button>(R.id.protect).setOnClickListener { requestVpnConsent() }
    }

    private fun accessToken(): String? =
        CredentialStore.preferences(this).getString("access_token", null)

    private fun authorization() = "Bearer ${accessToken()}"

    private fun login() {
        val identifier = findViewById<EditText>(R.id.identifier).text.toString()
        val password = findViewById<EditText>(R.id.password).text.toString()
        lifecycleScope.launch {
            try {
                val response = api.login(LoginRequest(identifier, password))
                if (response.ok && response.access_token != null) {
                    CredentialStore.preferences(this@MainActivity).edit()
                        .putString("access_token", response.access_token)
                        .putString("refresh_token", response.refresh_token)
                        .apply()
                    setStatus("Signed in.")
                } else setStatus("Sign-in failed.")
            } catch (error: Exception) {
                setStatus("Sign-in error: ${error.message}")
            }
        }
    }

    private fun register() {
        val identifier = findViewById<EditText>(R.id.identifier).text.toString()
        val password = findViewById<EditText>(R.id.password).text.toString()
        lifecycleScope.launch {
            try {
                val response = api.register(RegisterRequest(identifier, "Android User", password))
                setStatus(if (response.ok) "Account created. Sign in." else response.message ?: "Registration failed.")
            } catch (error: Exception) {
                setStatus("Registration error: ${error.message}")
            }
        }
    }

    private fun pair() {
        val token = accessToken()
        if (token.isNullOrBlank()) {
            setStatus("Sign in before pairing.")
            return
        }
        lifecycleScope.launch {
            try {
                val start = api.pairStart(authorization())
                if (!start.ok || start.code.isNullOrBlank()) {
                    setStatus(start.message ?: "Could not start pairing.")
                    return@launch
                }
                val pairingKey = CredentialStore.ensurePairingKey(this@MainActivity)
                val complete = api.pairComplete(authorization(),
                    PairCompleteRequest(start.code, pairingKey, "Android device"))
                setStatus(if (complete.ok) "Android device paired." else complete.message ?: "Pairing failed.")
            } catch (error: Exception) {
                setStatus("Pairing error: ${error.message}")
            }
        }
    }

    private fun requestVpnConsent() {
        val intent = VpnService.prepare(this)
        if (intent != null) startActivityForResult(intent, vpnRequest)
        else startProtection()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == vpnRequest && resultCode == Activity.RESULT_OK) startProtection()
        else if (requestCode == vpnRequest) setStatus("VPN permission denied.")
    }

    private fun startProtection() {
        val token = accessToken()
        if (token.isNullOrBlank()) {
            setStatus("Sign in before enabling protection.")
            return
        }
        lifecycleScope.launch {
            try {
                val wireguardKeyPair = KeyPair()
                val config = api.tunnelConfig(authorization(),
                    TunnelConfigRequest(wireguardKeyPair.publicKey.toBase64()))
                if (!config.ok || config.server_public_key.isNullOrBlank() ||
                    config.endpoint.isNullOrBlank() || config.assigned_address.isNullOrBlank()) {
                    setStatus("Tunnel is not configured on the server.")
                    return@launch
                }
                val allowed = config.allowed_ips ?: "0.0.0.0/0, ::/0"
                val dns = config.dns ?: "1.1.1.1"
                val wgConfig = """
                    [Interface]
                    PrivateKey = ${wireguardKeyPair.privateKey.toBase64()}
                    Address = ${config.assigned_address}
                    DNS = $dns

                    [Peer]
                    PublicKey = ${config.server_public_key}
                    Endpoint = ${config.endpoint}
                    AllowedIPs = $allowed
                """.trimIndent()
                CredentialStore.preferences(this@MainActivity).edit()
                    .putString("wireguard_config", wgConfig)
                    .putBoolean("vpn_enabled", true)
                    .apply()
                startForegroundService(Intent(this@MainActivity, SessionArmorVpnService::class.java))
                setStatus("VPN service started; tunnel status is verified only after handshake.")
            } catch (error: Exception) {
                setStatus("Tunnel setup error: ${error.message}")
            }
        }
    }

    private fun setStatus(text: String) {
        findViewById<TextView>(R.id.status).text = text
    }
}
