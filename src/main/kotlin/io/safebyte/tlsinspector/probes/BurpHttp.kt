package io.safebyte.tlsinspector.probes

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.RedirectionMode
import burp.api.montoya.http.RequestOptions
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import java.io.IOException

/**
 * Single entry point for every out-of-band HTTP call the probes make (OCSP responders,
 * CRL distribution points, crt.sh). Routing them through Montoya's HTTP API means they
 * honour Burp's upstream proxy, SOCKS and network settings, and upstream TLS
 * certificates are verified.
 *
 * The TLS handshake probes themselves deliberately do NOT use this: they speak raw TLS
 * over sockets to the target, which Montoya's HTTP layer cannot do.
 */
internal object BurpHttp {

    /** No response was received: timeout, connection refused, DNS failure, TLS verification failure. */
    class NoResponseException(url: String, timeoutMs: Long) :
        IOException("no response from $url within ${timeoutMs / 1000}s (timeout, unreachable, or upstream TLS verification failed)")

    fun send(
        api: MontoyaApi,
        request: HttpRequest,
        timeoutMs: Long,
        followRedirects: Boolean = false,
    ): HttpResponse {
        val options = RequestOptions.requestOptions()
            .withUpstreamTLSVerification()
            .withResponseTimeout(timeoutMs)
            .withRedirectionMode(if (followRedirects) RedirectionMode.ALWAYS else RedirectionMode.NEVER)
        val rr = api.http().sendRequest(request, options)
        if (!rr.hasResponse() || rr.response() == null) {
            throw NoResponseException(request.url(), timeoutMs)
        }
        return rr.response()
    }
}
