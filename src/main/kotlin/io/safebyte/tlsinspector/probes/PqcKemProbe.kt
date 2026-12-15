package io.safebyte.tlsinspector.probes

import io.safebyte.tlsinspector.PqcGroups
import io.safebyte.tlsinspector.PqcProbeOutcome
import io.safebyte.tlsinspector.ProbeContext
import io.safebyte.tlsinspector.ProtocolStatus
import io.safebyte.tlsinspector.TlsConfidence
import io.safebyte.tlsinspector.TlsConnector
import io.safebyte.tlsinspector.TlsProtocol
import io.safebyte.tlsinspector.TlsScanResult
import io.safebyte.tlsinspector.TlsSeverity
import io.safebyte.tlsinspector.reporting.TlsFinding

/**
 * Post-Quantum Key Exchange Readiness probe.
 *
 * Step 1 — Per-group enumeration. For each PQ group (hybrid X25519MLKEM768 /
 *   SecP256r1MLKEM768 / SecP384r1MLKEM1024, pure MLKEM512/768/1024, obsolete
 *   X25519Kyber768Draft00) send a ClientHello whose supported_groups lists ONLY that
 *   group and whose key_share is empty. With no classical fallback available, the server
 *   must either HelloRetryRequest for that group (supported) or abort (not supported).
 *   This avoids the silent-fallback false negative: a server offered X25519 next to a PQ
 *   group will often just pick X25519 to save a round trip.
 *
 * Step 2 — Browser-style negotiation. Send what Chrome/Firefox/iOS 26 send: groups
 *   [X25519MLKEM768, X25519, P-256] with key shares for X25519MLKEM768 (1216 bytes,
 *   well-formed ML-KEM-768 key) and X25519. The selected group is what real clients get.
 *
 * Step 3 — Large ClientHello tolerance. The step-2 ClientHello is > 1 KB and spans more
 *   than one TCP segment. If it gets no answer (reset / timeout) twice while the same
 *   ClientHello without the ML-KEM share succeeds, the server or a middlebox in front of
 *   it cannot handle PQ-sized ClientHellos: browsers and OSes that enable ML-KEM by
 *   default will fail to connect instead of falling back.
 */
class PqcKemProbe : TlsProbe {
    override val id = "PQC_KEM"
    override val displayName = "Post-Quantum Key Exchange Readiness"
    override val kind = ProbeKind.VULNERABILITY

    private val browserOffer = intArrayOf(PqcGroups.X25519MLKEM768, PqcGroups.X25519, PqcGroups.SECP256R1)
    private val browserShares = intArrayOf(PqcGroups.X25519MLKEM768, PqcGroups.X25519)
    private val baselineOffer = intArrayOf(PqcGroups.X25519, PqcGroups.SECP256R1)
    private val baselineShares = intArrayOf(PqcGroups.X25519)

    private val refs = listOf(
        "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
        "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8",
        "https://csrc.nist.gov/pubs/fips/203/final",
        "https://csrc.nist.gov/pubs/ir/8547/ipd",
    )

    override fun run(ctx: ProbeContext, result: TlsScanResult): List<TlsFinding> =
        runWithResult(ctx, result).findings

    override fun runWithResult(ctx: ProbeContext, result: TlsScanResult): ProbeResult {
        val started = System.currentTimeMillis()
        val elapsed = { System.currentTimeMillis() - started }

        val tls13Status = synchronized(result) { result.protocolsOffered[TlsProtocol.TLS_1_3] }
        if (tls13Status != ProtocolStatus.OFFERED) {
            return ProbeResult.notApplicable(id, displayName,
                "TLS 1.3 not offered — post-quantum key exchange requires TLS 1.3 (see TLS 1.3 finding)", elapsed())
        }

        val connector = TlsConnector(ctx)
        fun probe(offered: IntArray, shares: IntArray): PqcProbeOutcome = try {
            connector.probePqcSupportedGroups(offered, explicitShareGroups = shares)
        } catch (e: Exception) {
            PqcProbeOutcome.IoError(e.message ?: e.javaClass.simpleName)
        }

        // ── Step 1: per-group enumeration ─────────────────────────────────────
        val groupOutcome = LinkedHashMap<Int, PqcProbeOutcome>()
        for (g in PqcGroups.ALL_PQC) {
            if (ctx.cancelled()) return ProbeResult.notApplicable(id, displayName, "cancelled", elapsed())
            groupOutcome[g] = probe(intArrayOf(g), IntArray(0))
        }
        val supported = groupOutcome.filter { (g, o) ->
            (o is PqcProbeOutcome.HelloRetryRequest && o.selectedGroup == g) ||
                (o is PqcProbeOutcome.ServerHelloKeyShare && o.selectedGroup == g)
        }.keys.toList()
        val definitive = groupOutcome.values.count {
            it is PqcProbeOutcome.HelloRetryRequest || it is PqcProbeOutcome.ServerHelloKeyShare ||
                it is PqcProbeOutcome.AlertReceived
        }
        if (definitive == 0) {
            return ProbeResult.error(id, displayName,
                "No conclusive answer to any PQ group probe (${describe(groupOutcome.values.first())}) — " +
                    "cannot determine post-quantum support", elapsed())
        }
        val standardSupported = supported.filter { it in PqcGroups.STANDARD_PQC }

        // ── Step 2 + 3: browser-style negotiation and large ClientHello tolerance ──
        if (ctx.cancelled()) return ProbeResult.notApplicable(id, displayName, "cancelled", elapsed())
        var browser = probe(browserOffer, browserShares)
        var largeHelloIntolerant = false
        var baseline: PqcProbeOutcome? = null
        if (!progressed(browser)) {
            browser = probe(browserOffer, browserShares)  // rule out a transient failure
            if (!progressed(browser)) {
                baseline = probe(baselineOffer, baselineShares)
                largeHelloIntolerant = progressed(baseline) && isSilentFailure(browser)
            }
        }
        val browserGroup = (browser as? PqcProbeOutcome.ServerHelloKeyShare)?.selectedGroup
            ?: (browser as? PqcProbeOutcome.HelloRetryRequest)?.selectedGroup
        val browserGetsPq = browserGroup != null && browserGroup in PqcGroups.ALL_PQC

        // ── Findings ───────────────────────────────────────────────────────────
        val inventory = inventoryHtml(groupOutcome, browser)
        val findings = mutableListOf<TlsFinding>()

        if (largeHelloIntolerant) {
            findings += TlsFinding(
                id = "PQC_KEM:LARGE_CLIENTHELLO_INTOLERANCE",
                title = "Connection Fails with Post-Quantum (ML-KEM) ClientHello",
                severity = TlsSeverity.MEDIUM,
                confidence = TlsConfidence.FIRM,
                descriptionHtml = """
                    <p>A TLS 1.3 ClientHello identical to the one current browsers send &mdash;
                    offering <b>X25519MLKEM768</b> with a 1216-byte ML-KEM key share, plus an X25519
                    key share &mdash; received <b>no answer</b> (${describe(browser)}), on two attempts.
                    The same ClientHello without the ML-KEM key share succeeded (${describe(baseline!!)}).</p>
                    <p>A ClientHello carrying an ML-KEM key share is larger than 1 KB and no longer fits
                    in a single TCP segment. The server, or a load balancer / WAF / firewall in front of
                    it, mishandles it and drops or resets the connection instead of negotiating a
                    classical group. A correct server would simply select X25519.</p>
                    <p><b>Impact:</b> clients that enable hybrid post-quantum key exchange by default
                    &mdash; Chrome and Edge 131+, Firefox 132+, Safari / iOS / iPadOS / macOS 26, Go 1.24+
                    and OpenSSL 3.5+ based clients &mdash; may fail to connect to this service. This is an
                    availability problem today, not a future cryptographic risk.</p>
                    $inventory
                """.trimIndent(),
                remediationHtml = """
                    <p>Identify which hop drops the large ClientHello: test the origin directly and each
                    device in the path (load balancer, WAF, IPS, SSL inspection proxy). Typical causes are
                    TLS inspection engines that only parse a ClientHello contained in one TCP segment, or
                    fixed-size buffers in older load balancer firmware.</p>
                    <ul>
                    <li>Upgrade the affected device firmware / software; most vendors fixed this when browsers
                    enabled ML-KEM by default (2024).</li>
                    <li>Reproduce: <code>openssl s_client -connect host:443 -groups X25519MLKEM768:X25519</code>
                    (OpenSSL 3.5+) or <code>curl --curves X25519MLKEM768:X25519 https://host/</code>.</li>
                    </ul>
                """.trimIndent(),
                references = refs + "https://tldr.fail/",
            )
        }

        when {
            standardSupported.isEmpty() -> {
                val draftOnly = PqcGroups.X25519Kyber768Draft in supported
                findings += TlsFinding(
                    id = if (draftOnly) "PQC_KEM:OBSOLETE_KYBER_DRAFT_ONLY" else "PQC_KEM:PQC_NOT_SUPPORTED",
                    title = if (draftOnly) "Only Obsolete Kyber Draft Key Exchange Supported (No ML-KEM)"
                            else "Post-Quantum Key Exchange Not Supported",
                    severity = TlsSeverity.LOW,
                    confidence = if (groupOutcome[PqcGroups.X25519MLKEM768] is PqcProbeOutcome.AlertReceived)
                        TlsConfidence.CERTAIN else TlsConfidence.FIRM,
                    descriptionHtml = """
                        <p>The server supports TLS 1.3 but accepts none of the standardised post-quantum
                        key exchange groups based on <b>ML-KEM</b> (FIPS 203).
                        ${if (draftOnly) "It only accepts <b>X25519Kyber768Draft00</b> (0x6399), a pre-standard draft that browsers removed when they switched to ML-KEM. In practice no current client negotiates post-quantum key exchange with this server." else ""}</p>
                        <p>Every session is protected only by classical (EC)DHE. Traffic recorded today can be
                        decrypted once a cryptographically relevant quantum computer exists
                        (<b>harvest now, decrypt later</b>). Key exchange is the part of TLS where this risk
                        applies now; certificates/signatures can be migrated later.</p>
                        <p>Hybrid <b>X25519MLKEM768</b> is already negotiated by default by Chrome/Edge 131+,
                        Firefox 132+ and Apple platforms 26, so enabling it gives immediate protection for most
                        browser traffic. NIST IR 8547 (draft) deprecates 112-bit RSA/ECC key establishment after
                        2030; CNSA 2.0 requires ML-KEM for web servers and cloud services by 2033.</p>
                        $inventory
                    """.trimIndent(),
                    remediationHtml = """
                        <p>Enable hybrid ML-KEM key exchange (keep a classical fallback; it is negotiated
                        automatically with clients that lack ML-KEM):</p>
                        <ul>
                        <li><b>OpenSSL 3.5+</b> (required on Linux): <code>Groups = X25519MLKEM768:X25519:prime256v1</code></li>
                        <li><b>nginx</b> (built against OpenSSL 3.5+): <code>ssl_protocols TLSv1.3 TLSv1.2;</code>
                        <code>ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;</code></li>
                        <li><b>Apache httpd</b>: <code>SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1</code></li>
                        <li><b>Go 1.24+</b>: enabled by default in <code>crypto/tls</code>; <b>BoringSSL</b>, <b>rustls</b>: current releases support it.</li>
                        <li>RHEL 9 family: the system crypto policy may omit the hybrid group &mdash; check
                        <code>update-crypto-policies</code> for a PQ sub-policy.</li>
                        </ul>
                        ${if (draftOnly) "<p>Remove <code>X25519Kyber768Draft00</code> once ML-KEM is enabled.</p>" else ""}
                        <p>If a CDN/WAF terminates TLS, enable it there. Verify with
                        <code>openssl s_client -connect host:443 -groups X25519MLKEM768 -brief</code> and check that the
                        negotiated group is X25519MLKEM768 (a successful handshake alone may be a silent classical fallback).</p>
                    """.trimIndent(),
                    references = refs,
                )
            }

            !browserGetsPq && !largeHelloIntolerant && browserGroup != null -> {
                val browserGroupSupported = PqcGroups.X25519MLKEM768 in standardSupported
                findings += TlsFinding(
                    id = if (browserGroupSupported) "PQC_KEM:PQC_SUPPORTED_NOT_PREFERRED" else "PQC_KEM:BROWSER_GROUP_MISSING",
                    title = if (browserGroupSupported) "Post-Quantum Key Exchange Supported but Not Selected for Browsers"
                            else "Post-Quantum Groups Supported, but Not X25519MLKEM768 (Used by Browsers)",
                    severity = TlsSeverity.INFO,
                    confidence = TlsConfidence.FIRM,
                    descriptionHtml = """
                        <p>The server accepts ${standardSupported.joinToString { "<b>${PqcGroups.name(it)}</b>" }}, but when
                        offered a browser-style ClientHello (X25519MLKEM768 + X25519 key shares) it selected
                        <b>${PqcGroups.name(browserGroup!!)}</b>. Real-world clients therefore get classical key exchange
                        only, so the post-quantum support provides no protection against harvest-now-decrypt-later.</p>
                        ${if (!browserGroupSupported) "<p>Browsers and mainstream TLS stacks only offer <b>X25519MLKEM768</b>; the groups this server supports are not offered by them.</p>" else "<p>The server's group preference puts a classical group before X25519MLKEM768.</p>"}
                        $inventory
                    """.trimIndent(),
                    remediationHtml = """
                        <p>Put <code>X25519MLKEM768</code> first in the server group list, e.g. OpenSSL
                        <code>Groups = X25519MLKEM768:X25519:prime256v1</code>, nginx
                        <code>ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;</code>, and make sure the server
                        honours its own preference.</p>
                    """.trimIndent(),
                    references = refs,
                )
            }
        }

        synchronized(result) { result.findings.addAll(findings) }

        val summary = buildString {
            append(if (standardSupported.isEmpty()) "No ML-KEM group" else "ML-KEM: " + standardSupported.joinToString { PqcGroups.name(it) })
            if (PqcGroups.X25519Kyber768Draft in supported) append("; obsolete Kyber draft enabled")
            if (standardSupported.any { it in PqcGroups.MLKEM1024_LEVEL }) append("; ML-KEM-1024 level (CNSA 2.0) available")
            append("; browser-style ClientHello → ")
            append(if (browserGroup != null) PqcGroups.name(browserGroup) else describe(browser))
            if (largeHelloIntolerant) append("; FAILS on large (>1 KB) ClientHello")
        }

        return when {
            findings.isEmpty() -> ProbeResult.notVulnerable(id, displayName, elapsed()).copy(message = summary)
            largeHelloIntolerant -> ProbeResult.vulnerable(id, displayName, findings, elapsed(), summary)
            else -> ProbeResult.potentiallyVulnerable(id, displayName, findings, elapsed(), summary)
        }
    }

    /** The server answered the ClientHello (ServerHello, HRR or alert) — the handshake was processed. */
    private fun progressed(o: PqcProbeOutcome?): Boolean =
        o is PqcProbeOutcome.ServerHelloKeyShare || o is PqcProbeOutcome.HelloRetryRequest ||
            o is PqcProbeOutcome.AlertReceived

    /** Reset / timeout / no TLS response — what a middlebox choking on the ClientHello looks like. */
    private fun isSilentFailure(o: PqcProbeOutcome): Boolean =
        o is PqcProbeOutcome.NoResponse ||
            (o is PqcProbeOutcome.IoError && !o.reason.startsWith("connect failed"))

    private fun describe(o: PqcProbeOutcome): String = when (o) {
        is PqcProbeOutcome.ServerHelloKeyShare -> "ServerHello, group ${PqcGroups.name(o.selectedGroup)}"
        is PqcProbeOutcome.HelloRetryRequest -> "HelloRetryRequest for ${PqcGroups.name(o.selectedGroup)}"
        is PqcProbeOutcome.AlertReceived -> "alert ${o.description}"
        is PqcProbeOutcome.IoError -> "I/O error: ${o.reason}"
        PqcProbeOutcome.NoResponse -> "no response / connection reset"
    }

    private fun inventoryHtml(groups: Map<Int, PqcProbeOutcome>, browser: PqcProbeOutcome): String {
        val sb = StringBuilder()
        sb.append("<p><b>Post-quantum key exchange inventory</b></p><table border='1' cellpadding='3'>")
        sb.append("<tr><th>Group</th><th>Code</th><th>Supported</th><th>Server answer</th></tr>")
        for ((g, o) in groups) {
            val ok = (o is PqcProbeOutcome.HelloRetryRequest && o.selectedGroup == g) ||
                (o is PqcProbeOutcome.ServerHelloKeyShare && o.selectedGroup == g)
            val note = if (g == PqcGroups.X25519Kyber768Draft) " (obsolete draft)" else ""
            sb.append("<tr><td>${PqcGroups.name(g)}$note</td><td>${PqcGroups.hex(g)}</td>")
            sb.append("<td>${if (ok) "yes" else "no"}</td><td>${describe(o)}</td></tr>")
        }
        sb.append("</table>")
        sb.append("<p><b>Browser-style ClientHello</b> (X25519MLKEM768 + X25519 key shares): ${describe(browser)}</p>")
        return sb.toString()
    }
}
