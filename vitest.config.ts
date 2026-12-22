import { defineConfig } from "vitest/config";

export default defineConfig({
    test: {
        include: ["test/**/*.test.ts"],
        // Password hashing (scrypt) and the multi-process test are slow on a busy machine.
        testTimeout: 20_000,
    },
});
