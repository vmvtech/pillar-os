/** WebCrypto refuses to fill more than 65536 bytes per call. */
const GET_RANDOM_VALUES_MAX = 65536;
/**
 * The real environment: `Date.now`, `crypto.getRandomValues`, `setTimeout`.
 * Uses only globals that exist in browsers, WebViews and Node >= 19, so the
 * build stays free of Node types.
 */
export function realEnv() {
    return {
        now: () => Date.now(),
        random: (n) => {
            const out = new Uint8Array(n);
            for (let off = 0; off < n; off += GET_RANDOM_VALUES_MAX) {
                crypto.getRandomValues(out.subarray(off, Math.min(n, off + GET_RANDOM_VALUES_MAX)));
            }
            return out;
        },
        schedule: (fn, delayMs) => {
            const handle = setTimeout(fn, Math.max(0, delayMs));
            return () => clearTimeout(handle);
        },
    };
}
