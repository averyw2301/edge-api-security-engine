import java.util.HashMap;
import java.util.Map;

public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    /*
     * TODO (Stage 1): Per-IP token-bucket rate limiter.
     * - Look up 'ip' in 'buckets'. If absent, create a new TokenBucket starting
     *   full (tokens = bucketCapacity, lastMs = nowMs).
     * - Otherwise, compute elapsedSec = Math.max(0.0, (nowMs - lastMs) / 1000.0),
     *   refill tokens up to bucketCapacity, and update lastMs = nowMs.
     * - If tokens >= 1.0, consume 1.0 token and return true; else return false.
     */
    public boolean allowRateLimit(String ip, long nowMs) {


        TokenBucket b = buckets.get(ip);

        if (b == null) {
            b = new TokenBucket(bucketCapacity, nowMs);
            buckets.put(ip, b);
        } else {
            double elapsedSec = Math.max(0.0, (nowMs - b.lastMs) / 1000.0);

            b.tokens = Math.min(bucketCapacity, b.tokens + elapsedSec * refillPerSec);

            b.lastMs = nowMs;
        }
        if (b.tokens >= 1.0) {
            b.tokens -= 1.0;
            return true;
        }
        return false;
    }

    public String checkAuthAndBola(String token, String path) {
        if (token == null || token.equals("-")
                || !tokens.containsKey(token)) {
            return "UNAUTHENTICATED";
        }

        TokenInfo info = tokens.get(token);

        if (path == null || !path.startsWith("/")) {
            return "UNKNOWN_ROUTE";
        }

        String[] segs = path.substring(1).split("/", -1);

        if (segs.length < 2 || segs[1].isEmpty()
                || (!segs[0].equals("users")
                && !segs[0].equals("orders"))) {
            return "UNKNOWN_ROUTE";
        }

        if (info.role.equals("admin")
                || info.userId.equals(segs[1])) {
            return "OK";
        }

        return "BOLA_FORBIDDEN";
    }

    public boolean validateSchema(String method, String path, String body) {
        if ("GET".equals(method)) {
            return body == null || body.isEmpty() || body.equals("-");
        }

        if (!"POST".equals(method) || path == null
                || !path.startsWith("/orders/")) {
            return false;
        }

        if (body == null || body.isEmpty() || body.equals("-")) {
            return false;
        }

        Map<String, String> fields = new HashMap<>();

        for (String pair : body.split(";", -1)) {
            int eq = pair.indexOf('=');

            if (eq <= 0 || eq == pair.length() - 1) {
                return false;
            }

            String key = pair.substring(0, eq);
            String value = pair.substring(eq + 1);

            if (!key.equals("item") && !key.equals("amount")) {
                return false;
            }

            if (fields.containsKey(key)) {
                return false;
            }

            fields.put(key, value);
        }

        if (!fields.containsKey("item") || !fields.containsKey("amount")) {
            return false;
        }

        if (!fields.get("item").matches("[A-Za-z0-9_-]{1,32}")) {
            return false;
        }

        try {
            int amount = Integer.parseInt(fields.get("amount"));
            return amount >= 1 && amount <= 10000;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    public Main.Decision evaluate(Main.Request req) {
        if (!allowRateLimit(req.ip, req.timestampMs)) {
            return new Main.Decision(false, 429, "RATE_LIMIT", "-");
        }

        String reason = checkAuthAndBola(req.token, req.path);

        if (reason.equals("UNAUTHENTICATED")) {
            return new Main.Decision(false, 401, reason, "-");
        }

        if (!reason.equals("OK")) {
            return new Main.Decision(false, 403, reason, "-");
        }

        if (!validateSchema(req.method, req.path, req.body)) {
            return new Main.Decision(false, 400, "SCHEMA_INVALID", "-");
        }

        return new Main.Decision(true, 200, "OK",
                tokens.get(req.token).userId);
    }
}
