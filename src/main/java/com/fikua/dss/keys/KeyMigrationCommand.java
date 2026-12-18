package com.fikua.dss.keys;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;

import java.io.PrintStream;

/** The operator's command {@code migrate-keys-to-pkcs11} (fikua-docs ADR 0023 §7). */
public class KeyMigrationCommand implements ApplicationRunner {

    public static final String NAME = "migrate-keys-to-pkcs11";

    private final KeyMigration migration;
    private final PrintStream out;

    public KeyMigrationCommand(KeyMigration migration, PrintStream out) {
        this.migration = migration;
        this.out = out;
    }

    @Override
    public void run(ApplicationArguments arguments) {
        var moved = migration.run();
        moved.forEach(m -> out.println(m.credentialId() + ": "
                + (m.imported() ? "imported, checked, deleted from the database"
                                : "already in the token, checked, deleted from the database")));
        out.println(moved.size() + " keys moved. The database holds no key now: remove DSS_KEYS_MASTER_KEY.");
    }
}
