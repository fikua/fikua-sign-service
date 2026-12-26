package com.fikua.dss.trust;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.service.http.commons.FileCacheDataLoader;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.client.http.DSSFileLoader;
import eu.europa.esig.dss.spi.client.http.DataLoader;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Downloads a trusted list only when it changed: its publisher puts the list's
 * SHA-256 next to it, in a {@code .sha2} file (ETSI TS 119 612, clause 6.1). A list without
 * a usable {@code .sha2} file is downloaded every time, and every list once a
 * day, so a digest its publisher forgot to update does not hold it back. The
 * digest only saves a download: the signature is what makes a list trusted.
 *
 * <p>Not EU DSS's {@code Sha2FileCacheDataLoader}: with it a refresh without
 * changes took 33 s of CPU instead of 3 s (measured with 6.5.2).
 */
class UnchangedListLoader implements DSSFileLoader {

    private static final long serialVersionUID = 1L;
    private static final Pattern LIST_EXTENSION = Pattern.compile("\\.(xml|xtsl)$", Pattern.CASE_INSENSITIVE);
    private static final Duration MAX_AGE = Duration.ofDays(1);

    private final FileCacheDataLoader copies;
    private final DataLoader downloader;

    UnchangedListLoader(File directory, DataLoader downloader) {
        this.downloader = downloader;
        copies = new FileCacheDataLoader(downloader);
        copies.setFileCacheDirectory(directory);
        copies.setCacheExpirationTime(MAX_AGE.toMillis());
    }

    @Override
    public DSSDocument getDocument(String url) {
        var copy = copies.getDocumentFromCache(url);
        var unchanged = copy != null && matchesPublishedDigest(url, copy);
        // Without a forced refresh the copy is used until it is MAX_AGE old.
        return copies.getDocument(url, !unchanged);
    }

    private boolean matchesPublishedDigest(String url, DSSDocument copy) {
        var extension = LIST_EXTENSION.matcher(url);
        if (!extension.find()) {
            return false;
        }
        byte[] published;
        try {
            published = downloader.get(extension.replaceFirst(".sha2"));
        } catch (RuntimeException _) {
            return false; // not published: download the list
        }
        if (published == null) {
            return false;
        }
        var digest = copy.getDigestValue(DigestAlgorithm.SHA256);
        // Published as hexadecimal text, or as the 32 bytes.
        return Arrays.equals(digest, published)
                || DSSUtils.toHex(digest).equalsIgnoreCase(new String(published, StandardCharsets.US_ASCII).trim());
    }
}
