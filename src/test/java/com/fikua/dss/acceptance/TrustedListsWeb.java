package com.fikua.dss.acceptance;

import com.fikua.dss.support.TestCa;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.xades.signature.XAdESService;
import eu.europa.esig.dss.xades.tsl.TrustedListV6SignatureParametersBuilder;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * A web server of this machine that publishes a List of Trusted Lists and the
 * lists it points to (ETSI TS 119 612), all of invented countries and signed
 * with keys made for the test. It answers only when the test allows it, one
 * permit per answer, so the test decides when the service is loading the lists,
 * and it counts the lists the service has asked for and not received.
 */
final class TrustedListsWeb implements AutoCloseable {

    /** What is published at the address of a list. */
    enum Kind {
        GOOD,
        /** 404. */
        MISSING,
        /** Changed after it was signed. */
        TAMPERED,
        /** Signed with a key that the List of Trusted Lists does not announce. */
        UNANNOUNCED_SIGNER
    }

    /** One country: its list, with this number of trust services, each with a key of its own. */
    record Country(String code, Kind kind, int keys) {}

    private static final class Signer {
        final KeyPair pair = TestCa.newPair("secp256r1");
        final X509Certificate certificate = TestCa.selfSigned(pair);
    }

    private static final String LOTL = "/lotl.xml";
    /** Never requested: only announced in the List of Trusted Lists. */
    private static final String JOURNAL = "https://journal.example.invalid/signers";
    private static final Duration PATIENCE = Duration.ofSeconds(60);

    private final Signer lotlSigner = new Signer();
    private final List<Country> countries;
    private final Map<String, Signer> signers = new ConcurrentHashMap<>();
    private final Map<String, byte[]> published = new ConcurrentHashMap<>();
    private final Semaphore lotlAnswers = new Semaphore(0);
    private final Semaphore listAnswers = new Semaphore(0);
    private final ExecutorService threads = Executors.newCachedThreadPool(Thread.ofPlatform().daemon().factory());
    private final HttpServer server;
    private final List<String> requested = new ArrayList<>();
    private int waitingLists;
    private int waitingLotls;

    TrustedListsWeb(List<Country> countries) throws IOException {
        this.countries = countries;
        countries.forEach(c -> signers.put(c.code(), new Signer()));
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(threads);
        server.createContext("/", this::answer);
        publish(1);
        server.start();
    }

    @Override
    public void close() {
        server.stop(0);
        threads.shutdownNow();
    }

    Map<String, String> properties(Path cache, Duration refresh) {
        return Map.of("dss.trusted-lists.enabled", "true",
                "dss.trusted-lists.lotl-url", url(LOTL),
                "dss.trusted-lists.official-journal-url", JOURNAL,
                "dss.trusted-lists.cache-directory", cache.toString(),
                "dss.trusted-lists.refresh", refresh.toString());
    }

    /**
     * A folder for the start of the classpath in which the signer of this List
     * of Trusted Lists is the one that the Official Journal announced.
     */
    void announceSigner(Path classpath) throws IOException, GeneralSecurityException {
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("lotl-signer", lotlSigner.certificate);
        Files.createDirectories(classpath.resolve("trust"));
        try (var out = Files.newOutputStream(classpath.resolve("trust/eu-lotl-signers.p12"))) {
            store.store(out, "dss-password".toCharArray());
        }
    }

    // -- what the service sees and when ------------------------------------------

    void answerLotl() {
        lotlAnswers.release();
    }

    /** Answers one request of each list. */
    void answerLists() {
        listAnswers.release(countries.size());
    }

    synchronized boolean lotlIsAwaited() {
        return waitingLotls > 0;
    }

    synchronized int listsAwaited() {
        return waitingLists;
    }

    /** The lists requested, with repetitions. */
    synchronized List<String> requested() {
        return List.copyOf(requested);
    }

    /**
     * How many lists the service is loading at once: those it has requested when
     * it stops asking for more. None has been answered, so with N at once there
     * are N requests waiting.
     */
    int listsLoadedAtOnce() {
        RunningService.pause();
        var most = 0;
        var quietSince = System.nanoTime();
        while (System.nanoTime() - quietSince < Duration.ofSeconds(1).toNanos()) {
            var now = listsAwaited();
            if (now > most) {
                most = now;
                quietSince = System.nanoTime();
            }
            RunningService.pause();
        }
        return most;
    }

    private void answer(HttpExchange exchange) throws IOException {
        try (exchange) {
            var path = exchange.getRequestURI().getPath();
            var isLotl = LOTL.equals(path);
            // No list has a .sha2 file: every refresh downloads them.
            if (isLotl || path.endsWith(".xml")) {
                arrived(path, isLotl);
                try {
                    if (!(isLotl ? lotlAnswers : listAnswers).tryAcquire(PATIENCE.toSeconds(), TimeUnit.SECONDS)) {
                        throw new IOException("the test did not allow the answer of " + path);
                    }
                } finally {
                    // Before the answer: the request that follows it is not at the same time.
                    left(isLotl);
                }
            }
            var body = published.get(path);
            exchange.sendResponseHeaders(body == null ? 404 : 200, body == null ? -1 : body.length);
            if (body != null) {
                exchange.getResponseBody().write(body);
            }
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
        }
    }

    private synchronized void arrived(String path, boolean isLotl) {
        if (isLotl) {
            waitingLotls++;
        } else {
            waitingLists++;
            requested.add(path.substring(1, path.length() - ".xml".length()));
        }
    }

    private synchronized void left(boolean isLotl) {
        if (isLotl) {
            waitingLotls--;
        } else {
            waitingLists--;
        }
    }

    // -- the lists ---------------------------------------------------------------

    /** Issues every list again, with this sequence number and new trust services. */
    void publish(int sequence) {
        var pointers = countries.stream().map(c -> pointer(c.code(), signers.get(c.code()).certificate))
                .collect(Collectors.joining());
        published.put(LOTL, sign(list("EU", sequence, "EUlistofthelists", "EUlistofthelists",
                "<OtherTSLPointer>" + location(LOTL, lotlSigner.certificate, "EU", "EUlistofthelists")
                        + "</OtherTSLPointer>" + pointers, ""), lotlSigner));
        for (var country : countries) {
            var services = IntStream.range(0, country.keys()).mapToObj(i -> service(country.code(), i))
                    .collect(Collectors.joining());
            var xml = list(country.code(), sequence, "EUgeneric", "EUappropriate",
                    pointer("EU", lotlSigner.certificate), provider(country.code(), services));
            var path = "/" + country.code() + ".xml";
            switch (country.kind()) {
                case GOOD -> published.put(path, sign(xml, signers.get(country.code())));
                case UNANNOUNCED_SIGNER -> published.put(path, sign(xml, new Signer()));
                case TAMPERED -> {
                    var signed = new String(sign(xml, signers.get(country.code())), StandardCharsets.UTF_8);
                    var changed = signed.replace("Invented service 0 of", "Another service 0 of");
                    if (changed.equals(signed)) {
                        throw new IllegalStateException("nothing changed");
                    }
                    published.put(path, changed.getBytes(StandardCharsets.UTF_8));
                }
                case MISSING -> { }
            }
        }
    }

    private String url(String path) {
        return "http://localhost:" + server.getAddress().getPort() + path;
    }

    private static byte[] sign(String xml, Signer signer) {
        try {
            var document = new InMemoryDocument(xml.getBytes(StandardCharsets.UTF_8), "list.xml");
            var parameters = new TrustedListV6SignatureParametersBuilder(new CertificateToken(signer.certificate), document)
                    .setDigestAlgorithm(DigestAlgorithm.SHA256).setEncryptionAlgorithm(EncryptionAlgorithm.ECDSA).build();
            var service = new XAdESService(new CommonCertificateVerifier());
            var signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(signer.pair.getPrivate());
            signature.update(service.getDataToSign(document, parameters).getBytes());
            return DSSUtils.toByteArray(service.signDocument(document, parameters,
                    new SignatureValue(parameters.getSignatureAlgorithm(), signature.sign())));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String base64(X509Certificate certificate) {
        try {
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private String pointer(String code, X509Certificate signer) {
        var isLotl = "EU".equals(code);
        return "<OtherTSLPointer>" + location(isLotl ? LOTL : "/" + code + ".xml", signer, code,
                isLotl ? "EUlistofthelists" : "EUgeneric") + "</OtherTSLPointer>";
    }

    private String location(String path, X509Certificate signer, String territory, String type) {
        return """
                <ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId><X509Certificate>%s</X509Certificate>\
                </DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>
                <TSLLocation>%s</TSLLocation>
                <AdditionalInformation>
                  <OtherInformation><TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/%s</TSLType></OtherInformation>
                  <OtherInformation><SchemeTerritory>%s</SchemeTerritory></OtherInformation>
                  <OtherInformation><ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType></OtherInformation>
                  <OtherInformation><SchemeOperatorName><Name xml:lang="en">Invented operator of %s</Name>\
                </SchemeOperatorName></OtherInformation>
                  <OtherInformation><SchemeTypeCommunityRules><URI xml:lang="en">\
                http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUcommon</URI></SchemeTypeCommunityRules></OtherInformation>
                </AdditionalInformation>
                """.formatted(base64(signer), url(path), type, territory, territory);
    }

    private static String list(String territory, int sequence, String type, String approach, String pointers,
                               String providers) {
        var now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        return """
                <?xml version="1.0" encoding="UTF-8"?>
                <TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" \
                xmlns:ns3="http://uri.etsi.org/02231/v2/additionaltypes#" Id="list-%1$s-%2$d" \
                TSLTag="http://uri.etsi.org/19612/TSLTag">
                <SchemeInformation>
                <TSLVersionIdentifier>6</TSLVersionIdentifier>
                <TSLSequenceNumber>%2$d</TSLSequenceNumber>
                <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/%3$s</TSLType>
                <SchemeOperatorName><Name xml:lang="en">Invented operator of %1$s</Name></SchemeOperatorName>
                <SchemeOperatorAddress><PostalAddresses><PostalAddress xml:lang="en"><StreetAddress>1 Invented Street\
                </StreetAddress><Locality>Invented</Locality><CountryName>%1$s</CountryName></PostalAddress></PostalAddresses>
                <ElectronicAddress><URI xml:lang="en">mailto:operator@example.invalid</URI></ElectronicAddress>\
                </SchemeOperatorAddress>
                <SchemeName><Name xml:lang="en">%1$s:Invented list</Name></SchemeName>
                <SchemeInformationURI><URI xml:lang="en">%4$s</URI></SchemeInformationURI>
                <StatusDeterminationApproach>http://uri.etsi.org/TrstSvc/TrustedList/StatusDetn/%5$s\
                </StatusDeterminationApproach>
                <SchemeTypeCommunityRules><URI xml:lang="en">http://uri.etsi.org/TrstSvc/TrustedList/schemerules/EUcommon\
                </URI></SchemeTypeCommunityRules>
                <SchemeTerritory>%1$s</SchemeTerritory>
                <PolicyOrLegalNotice><TSLLegalNotice xml:lang="en">Test data.</TSLLegalNotice></PolicyOrLegalNotice>
                <HistoricalInformationPeriod>65535</HistoricalInformationPeriod>
                <PointersToOtherTSL>%6$s</PointersToOtherTSL>
                <ListIssueDateTime>%7$s</ListIssueDateTime>
                <NextUpdate><dateTime>%8$s</dateTime></NextUpdate>
                <DistributionPoints><URI>https://lists.example.invalid/%1$s.xml</URI></DistributionPoints>
                </SchemeInformation>%9$s
                </TrustServiceStatusList>
                """.formatted(territory, sequence, type, JOURNAL, approach, pointers, now,
                now.plus(Duration.ofDays(30)), providers);
    }

    private static String provider(String territory, String services) {
        return """

                <TrustServiceProviderList><TrustServiceProvider><TSPInformation>
                <TSPName><Name xml:lang="en">Invented provider of %1$s</Name></TSPName>
                <TSPTradeName><Name xml:lang="en">VAT%1$s-00000000</Name></TSPTradeName>
                <TSPAddress><PostalAddresses><PostalAddress xml:lang="en"><StreetAddress>2 Invented Street</StreetAddress>\
                <Locality>Invented</Locality><CountryName>%1$s</CountryName></PostalAddress></PostalAddresses>
                <ElectronicAddress><URI xml:lang="en">mailto:provider@example.invalid</URI></ElectronicAddress></TSPAddress>
                <TSPInformationURI><URI xml:lang="en">https://provider.example.invalid/</URI></TSPInformationURI>
                </TSPInformation><TSPServices>%2$s</TSPServices></TrustServiceProvider></TrustServiceProviderList>
                """.formatted(territory, services);
    }

    private static String service(String territory, int index) {
        var certificate = TestCa.selfSigned(TestCa.newPair("secp256r1"));
        return """
                <TSPService><ServiceInformation>
                <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
                <ServiceName><Name xml:lang="en">Invented service %d of %s</Name></ServiceName>
                <ServiceDigitalIdentity><DigitalId><X509Certificate>%s</X509Certificate></DigitalId></ServiceDigitalIdentity>
                <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
                <StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime>
                </ServiceInformation></TSPService>
                """.formatted(index, territory, base64(certificate));
    }
}
