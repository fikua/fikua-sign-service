package com.fikua.dss.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

/**
 * A SoftHSM2 token for the tests, made once per test run in the folder that
 * build.gradle gives through SOFTHSM2_CONF. Absent when SoftHSM2 is not installed.
 */
public final class SoftHsm {

    public static final String PIN = "1234";

    private static final List<String> LIBRARIES = List.of(
            "/usr/lib/softhsm/libsofthsm2.so",                     // Debian, Ubuntu, Alpine
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/opt/homebrew/lib/softhsm/libsofthsm2.so",            // Homebrew, Apple silicon
            "/usr/local/lib/softhsm/libsofthsm2.so");

    private static final List<String> UTILS = List.of(
            "/usr/bin/softhsm2-util", "/opt/homebrew/bin/softhsm2-util", "/usr/local/bin/softhsm2-util");

    private static final Optional<String> LIBRARY = init();

    private SoftHsm() {}

    /** The library, with a token initialised in slot list index 0. */
    public static Optional<String> library() {
        return LIBRARY;
    }

    public static boolean available() {
        return LIBRARY.isPresent();
    }

    private static Optional<String> init() {
        var conf = System.getenv("SOFTHSM2_CONF");
        var library = LIBRARIES.stream().filter(l -> Files.isReadable(Path.of(l))).findFirst();
        var util = UTILS.stream().filter(u -> Files.isExecutable(Path.of(u))).findFirst();
        if (conf == null || library.isEmpty() || util.isEmpty()) {
            return Optional.empty();
        }
        try {
            var process = new ProcessBuilder(util.get(), "--init-token", "--free", "--label", "fikua-sign-test",
                    "--pin", PIN, "--so-pin", "5678").redirectErrorStream(true).start();
            var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (process.waitFor() != 0) {
                throw new IllegalStateException("softhsm2-util failed: " + output);
            }
            return library;
        } catch (IOException e) {
            throw new UncheckedIOException("softhsm2-util did not run", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
