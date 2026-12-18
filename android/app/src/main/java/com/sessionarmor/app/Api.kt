package com.sessionarmor.app

import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST

data class LoginRequest(val identifier: String, val password: String)
data class LoginResponse(val ok: Boolean, val access_token: String?, val refresh_token: String?, val expires_at: String?)
data class RegisterRequest(val email: String, val display_name: String, val password: String)
data class BasicResponse(val ok: Boolean, val code: String?, val message: String?, val request_uid: String?, val expires_in: Int?)
data class PairCompleteRequest(val code: String, val public_key: String, val name: String)
data class TunnelConfigRequest(val public_key: String)
data class TunnelConfigResponse(
    val ok: Boolean,
    val server_public_key: String?,
    val endpoint: String?,
    val assigned_address: String?,
    val dns: String?,
    val allowed_ips: String?
)
data class StatusResponse(val ok: Boolean, val paired: Boolean?, val protection: Map<String, String>?)

interface SessionArmorApi {
    @POST("api/mobile/auth/login")
    suspend fun login(@Body request: LoginRequest): LoginResponse

    @POST("api/mobile/auth/register")
    suspend fun register(@Body request: RegisterRequest): BasicResponse

    @POST("api/mobile/pair/start")
    suspend fun pairStart(@Header("Authorization") authorization: String): BasicResponse

    @POST("api/mobile/pair/complete")
    suspend fun pairComplete(
        @Header("Authorization") authorization: String,
        @Body request: PairCompleteRequest
    ): BasicResponse

    @POST("api/mobile/tunnel/config")
    suspend fun tunnelConfig(
        @Header("Authorization") authorization: String,
        @Body request: TunnelConfigRequest
    ): TunnelConfigResponse

    @POST("api/mobile/devices/status")
    suspend fun status(@Header("Authorization") authorization: String): StatusResponse
}
