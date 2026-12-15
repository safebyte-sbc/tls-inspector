package io.safebyte.tlsinspector

import burp.api.montoya.MontoyaApi
import io.safebyte.tlsinspector.probes.PqcKemProbe
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue

class PqcKemProbeTest {

    @Test
    fun `ML-KEM-768 encapsulation key is 1184 bytes with every coefficient below q`() {
        val ek = ClientHelloBuilder.mlKemEncapsulationKey(3)
        assertEquals(1184, ek.size)
        for (i in 0 until 1152 step 3) {
            val b0 = ek[i].toInt() and 0xFF; val b1 = ek[i + 1].toInt() and 0xFF; val b2 = ek[i + 2].toInt() and 0xFF
            val c0 = b0 or ((b1 and 0x0F) shl 8)
            val c1 = (b1 ushr 4) or (b2 shl 4)
            assertTrue(c0 < 3329 && c1 < 3329, "coefficient out of range at $i")
        }
    }

    @Test
    fun `browser-style ClientHello has no duplicate extensions and exceeds 1 KB`() {
        val hello = ClientHelloBuilder.buildTls13ClientHelloWithShares(
            "example.com",
            intArrayOf(PqcGroups.X25519MLKEM768, PqcGroups.X25519, PqcGroups.SECP256R1),
            intArrayOf(PqcGroups.X25519MLKEM768, PqcGroups.X25519),
        )
        assertTrue(hello.size > 1024, "size ${hello.size}")
        val types = extensionTypes(hello)
        assertEquals(types.size, types.toSet().size, "duplicate extension types: $types")
        assertTrue(0x000A in types && 0x0033 in types && 0x000D in types && 0x002B in types)
    }

    /**
     * Live end-to-end check. Opt-in:
     *   PQC_LIVE_TARGET=host:port [PQC_LIVE_SNI=name] [PQC_LIVE_EXPECT=<finding id suffix>|NONE]
     */
    @Test
    fun `live target`() {
        val target = System.getenv("PQC_LIVE_TARGET")
        assumeTrue(!target.isNullOrBlank(), "PQC_LIVE_TARGET not set")
        val (host, port) = target!!.split(":").let { it[0] to it[1].toInt() }
        val sni = System.getenv("PQC_LIVE_SNI") ?: host
        val result = TlsScanResult(target = target, startedAt = Instant.now())
        result.protocolsOffered[TlsProtocol.TLS_1_3] = ProtocolStatus.OFFERED
        val ctx = ProbeContext(host, port, sni, stubApi(), ScanBudget.NORMAL, { false })
        val pr = PqcKemProbe().runWithResult(ctx, result)
        val ids = pr.findings.map { it.id.substringAfter(':') }
        println("LIVE $target → verdict=${pr.verdict} msg=${pr.message} findings=$ids")
        when (val expect = System.getenv("PQC_LIVE_EXPECT")) {
            null -> {}
            "NONE" -> assertTrue(ids.isEmpty(), "expected no findings, got $ids")
            else -> assertTrue(expect in ids, "expected $expect, got $ids")
        }
        assertEquals(pr.findings.size, result.findings.size, "findings must be recorded in the scan result")
    }

    private fun stubApi(): MontoyaApi = java.lang.reflect.Proxy.newProxyInstance(
        MontoyaApi::class.java.classLoader, arrayOf(MontoyaApi::class.java)
    ) { _, m, _ -> throw UnsupportedOperationException("MontoyaApi.${m.name} not available in tests") } as MontoyaApi

    private fun extensionTypes(record: ByteArray): List<Int> {
        var p = 5 + 4 + 2 + 32               // record hdr, hs hdr, version, random
        p += 1 + (record[p].toInt() and 0xFF) // session id
        val cs = ((record[p].toInt() and 0xFF) shl 8) or (record[p + 1].toInt() and 0xFF); p += 2 + cs
        p += 1 + (record[p].toInt() and 0xFF) // compression
        val end = p + 2 + (((record[p].toInt() and 0xFF) shl 8) or (record[p + 1].toInt() and 0xFF)); p += 2
        val types = mutableListOf<Int>()
        while (p + 4 <= end) {
            types += ((record[p].toInt() and 0xFF) shl 8) or (record[p + 1].toInt() and 0xFF)
            p += 4 + (((record[p + 2].toInt() and 0xFF) shl 8) or (record[p + 3].toInt() and 0xFF))
        }
        return types
    }
}
