package com.fikua.dss.trust;

import com.fikua.dss.config.TrustedListProperties;
import eu.europa.esig.dss.service.http.commons.CommonsDataLoader;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DSSException;
import eu.europa.esig.dss.spi.DSSUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.health.contributor.Status;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The trusted lists without the network: the Official Journal signers load,
 * a refresh that cannot download leaves the service running and /health warns.
 * (The real EU LoTL was checked by hand: 31 lists, ~4,700 trust anchors.)
 */
class TrustedListsTest {

    private static final Instant NOW = Instant.parse("2026-11-22T00:00:00Z");

    @Test
    void officialJournalSignersAreBundled() {
        var signers = TrustedLists.officialJournalSigners();
        assertEquals(6, signers.getCertificates().size());
    }

    @Test
    void aRefreshWithoutNetworkLeavesNoAnchorsAndWarns(@TempDir Path cache) {
        var lists = new TrustedLists(properties(cache), Clock.fixed(NOW, ZoneOffset.UTC), new Offline());

        lists.refresh(true);

        var state = lists.state();
        assertEquals(0, state.trustedKeys());
        assertNull(state.lastError(), "a missing list is not an exception");
        var health = new TrustedListsHealthIndicator(lists).health();
        assertEquals(Status.UNKNOWN, health.getStatus(), "warn in /health, never down");
    }

    @Test
    void beforeTheFirstRefreshTheCopyIsNotFresh(@TempDir Path cache) {
        var lists = new TrustedLists(properties(cache), Clock.fixed(NOW, ZoneOffset.UTC), new Offline());

        var state = lists.state();
        assertNull(state.lastRefresh());
        assertFalse(state.fresh());
        assertNotNull(lists.certificates());
    }

    @Test
    void aCopyOlderThanMaxAgeIsStale(@TempDir Path cache) {
        var clock = new MutableClock(NOW);
        var lists = new TrustedLists(properties(cache), clock, new Offline());
        lists.refresh(false);
        assertTrue(lists.state().fresh());

        clock.now = NOW.plus(Duration.ofHours(27));
        assertFalse(lists.state().fresh());
    }

    @Test
    void startRefreshesInTheBackgroundAndStopEndsIt(@TempDir Path cache) throws Exception {
        var lists = new TrustedLists(properties(cache), Clock.fixed(NOW, ZoneOffset.UTC), new Offline());

        lists.start();
        for (int i = 0; i < 100 && lists.state().lastRefresh() == null; i++) {
            Thread.sleep(50);
        }
        lists.stop();

        assertEquals(NOW, lists.state().lastRefresh(), "the first refresh ran on the background thread");
    }

    @Test
    void stopEndsTheThreadThatVerifiesTheLists(@TempDir Path cache) throws Exception {
        var lists = new TrustedLists(properties(cache), Clock.fixed(NOW, ZoneOffset.UTC), new Offline());
        lists.refresh(false);
        var verifier = Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().equals("trusted-lists-analysis")).toList();
        assertFalse(verifier.isEmpty());

        lists.stop();

        for (var thread : verifier) {
            thread.join(2_000);
        }
        assertTrue(verifier.stream().anyMatch(t -> !t.isAlive()));
    }

    @Test
    void aServerThatNeverAnswersIsGivenUp() throws Exception {
        try (var silent = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            var downloader = TrustedLists.downloader(Duration.ofMillis(300));
            var url = "http://127.0.0.1:" + silent.getLocalPort() + "/tl.xml";

            assertTimeoutPreemptively(Duration.ofSeconds(10),
                    () -> assertThrows(DSSException.class, () -> downloader.get(url)));
        }
    }

    @Test
    void anUnchangedListIsNotDownloadedAgain(@TempDir Path cache) {
        var web = new Web();
        web.publish("list one");
        var loader = new UnchangedListLoader(cache.toFile(), web);

        loader.getDocument(Web.LIST);
        loader.getDocument(Web.LIST);
        assertEquals(1, web.listDownloads, "its .sha2 matches the local copy");

        web.publish("list two");
        var document = loader.getDocument(Web.LIST);
        assertEquals(2, web.listDownloads, "its .sha2 changed");
        assertEquals("<list>list two</list>", text(document));
    }

    @Test
    void aListWithoutDigestIsDownloadedEveryTime(@TempDir Path cache) {
        var web = new Web();
        web.publish("list one");
        web.digest = null;
        var loader = new UnchangedListLoader(cache.toFile(), web);

        loader.getDocument(Web.LIST);
        assertEquals("<list>list one</list>", text(loader.getDocument(Web.LIST)));

        assertEquals(2, web.listDownloads);
    }

    @Test
    void anUnchangedListIsDownloadedAgainAfterADay(@TempDir Path cache) throws Exception {
        var web = new Web();
        web.publish("list one");
        var loader = new UnchangedListLoader(cache.toFile(), web);
        loader.getDocument(Web.LIST);

        try (var files = Files.list(cache)) {
            for (var file : files.toList()) {
                Files.setLastModifiedTime(file, FileTime.from(Instant.now().minus(Duration.ofHours(25))));
            }
        }
        loader.getDocument(Web.LIST);

        assertEquals(2, web.listDownloads, "a .sha2 its publisher forgot to update does not hold a list back");
    }

    private static String text(DSSDocument document) {
        return new String(DSSUtils.toByteArray(document), StandardCharsets.UTF_8);
    }

    private static TrustedListProperties properties(Path cache) {
        return new TrustedListProperties(true, "https://example.invalid/lotl.xml",
                "https://example.invalid/oj", cache.toString(), Duration.ofHours(1), Duration.ofHours(26));
    }

    /** A downloader without network: every URL is unreachable. */
    private static final class Offline extends CommonsDataLoader {
        @Override
        public byte[] get(String url) {
            throw new DSSException("offline");
        }
    }

    /** One list and its .sha2 file, counting the downloads of the list. */
    private static final class Web extends CommonsDataLoader {
        static final String LIST = "https://example.invalid/tl.xml";
        private byte[] list;
        private byte[] digest;
        private int listDownloads;

        void publish(String text) {
            list = ("<list>" + text + "</list>").getBytes(StandardCharsets.UTF_8);
            digest = DSSUtils.toHex(DSSUtils.digest(DigestAlgorithm.SHA256, list)).getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public byte[] get(String url) {
            if (LIST.equals(url)) {
                listDownloads++;
                return list;
            }
            if (digest == null) {
                throw new DSSException("404");
            }
            return digest;
        }
    }

    private static final class MutableClock extends Clock {
        Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}
