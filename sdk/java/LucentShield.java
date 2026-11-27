// Lucent Shield SDK for Java (11 or newer). One file, no libraries.
//
// Tells Lucent Shield's Detective what your application sees: failed and
// successful sign-ins, refused requests and errors. Every 30 seconds it sends
// a summary: counts, the busiest addresses and a few examples. It never sends
// request bodies, headers, cookies or query strings, and user names are
// hashed with your app key before they leave your server.
//
//   LucentShield shield = new LucentShield("https://shield.example.com", System.getenv("LUCENT_APP_KEY"));
//   shield.loginFailed(user, ip);       // in your sign-in handler
//   shield.loginSucceeded(user, ip);
//   shield.accessDenied(ip, path);
//   shield.error(exception, path);
//   shield.response(status, ip, path);  // from a filter: counts 401, 403 and 5xx answers
//
// Put the file in your source tree (it has no package line; add yours).
// If Lucent Shield cannot be reached, events are dropped, and your
// application is never slowed down or stopped.

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class LucentShield implements AutoCloseable {
  public static final String VERSION = "1.0.0";
  private static final String[] KINDS = {"loginFailed", "loginSucceeded", "accessDenied", "error"};

  private final String url;
  private final String key;
  private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
  private ScheduledExecutorService timer;
  private volatile boolean enabled;

  private Instant from;
  private Map<String, Integer> counts;
  private Map<String, Source> sources;
  private Set<String> users;
  private Map<String, Err> errors;
  private List<Sample> samples;

  private static final class Source { String ip; int loginFailed, loginSucceeded, accessDenied; Set<String> users = new HashSet<>(); }
  private static final class Err { String name, message, path; int count; }
  private static final class Sample { String at, kind, ip, path; int status; }

  public LucentShield(String url, String key) { this(url, key, 30); }

  public LucentShield(String url, String key, int flushSeconds) {
    this.url = url == null ? "" : url.replaceAll("/+$", "");
    this.key = key == null ? "" : key;
    boolean ok = !this.url.isEmpty() && !this.key.isEmpty()
        && (this.url.startsWith("https://") || this.url.startsWith("http://127.0.0.1") || this.url.startsWith("http://localhost"));
    this.enabled = ok;
    reset();
    if (ok) {
      timer = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "lucent-shield"); t.setDaemon(true); return t; });
      long every = Math.max(5, flushSeconds);
      timer.scheduleAtFixedRate(() -> { try { flush(); } catch (Exception ignored) { } }, every, every, TimeUnit.SECONDS);
    }
  }

  private void reset() {
    from = Instant.now();
    counts = new LinkedHashMap<>();
    for (String k : KINDS) counts.put(k, 0);
    sources = new HashMap<>();
    users = new HashSet<>();
    errors = new LinkedHashMap<>();
    samples = new ArrayList<>();
  }

  private static String clip(String v, int n) { return v == null ? "" : v.length() > n ? v.substring(0, n) : v; }
  private static String cleanPath(String p) { return clip(p == null ? "" : p.split("\\?", 2)[0], 160); }
  private static String stamp(Instant t) { return t.truncatedTo(ChronoUnit.MILLIS).toString(); }

  /** A short, one-way fingerprint of a user name: Lucent Shield can count accounts, never read them. */
  public String hashUser(String user) {
    if (user == null || user.isEmpty()) return "";
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      byte[] d = mac.doFinal(user.toLowerCase().getBytes(StandardCharsets.UTF_8));
      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < 8; i++) sb.append(String.format("%02x", d[i]));
      return sb.toString();
    } catch (Exception e) { return ""; }
  }

  private synchronized void record(String kind, String ip, String user, String path, int status) {
    if (!enabled) return;
    counts.merge(kind, 1, Integer::sum);
    String addr = clip(ip, 64);
    String h = hashUser(user);
    if (!addr.isEmpty() && !kind.equals("error")) {
      Source s = sources.get(addr);
      if (s == null && sources.size() < 500) { s = new Source(); s.ip = addr; sources.put(addr, s); }
      if (s != null) {
        if (kind.equals("loginFailed")) { s.loginFailed++; if (!h.isEmpty()) s.users.add(h); }
        else if (kind.equals("loginSucceeded")) s.loginSucceeded++;
        else if (kind.equals("accessDenied")) s.accessDenied++;
      }
    }
    if (!h.isEmpty() && users.size() < 5000) users.add(h);
    if (samples.size() < 10) {
      Sample x = new Sample(); x.at = stamp(Instant.now()); x.kind = kind; x.ip = addr; x.path = cleanPath(path); x.status = status;
      samples.add(x);
    }
  }

  private synchronized void addError(String name, String message, String path) {
    String k = name + "|" + message;
    Err e = errors.get(k);
    if (e == null) {
      if (errors.size() >= 50) return;
      e = new Err(); e.name = clip(name, 60); e.message = message; e.path = cleanPath(path);
      errors.put(k, e);
    }
    e.count++;
  }

  public void loginFailed(String user, String ip) { record("loginFailed", ip, user, "", 0); }
  public void loginSucceeded(String user, String ip) { record("loginSucceeded", ip, user, "", 0); }
  public void accessDenied(String ip, String path) { record("accessDenied", ip, null, path, 403); }

  /** Records an error: its class name and the first line of its message, never the stack trace. */
  public void error(Throwable t, String path) {
    if (!enabled) return;
    record("error", "", null, path, 0);
    String name = t == null ? "Error" : t.getClass().getSimpleName();
    String msg = t == null || t.getMessage() == null ? "" : clip(t.getMessage().split("\n", 2)[0], 160);
    addError(name, msg, path);
  }

  /** Call from a servlet filter or interceptor after the answer is known: counts 401, 403 and 5xx. */
  public void response(int status, String ip, String path) {
    if (status == 401 || status == 403) record("accessDenied", ip, null, path, status);
    else if (status >= 500) { record("error", "", null, path, status); addError("HTTP " + status, "", path); }
  }

  private static String q(String s) {
    StringBuilder b = new StringBuilder("\"");
    for (char c : s.toCharArray()) {
      if (c == '"' || c == '\\') b.append('\\').append(c);
      else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
      else b.append(c);
    }
    return b.append('"').toString();
  }

  /** What would be sent now, as JSON. */
  public synchronized String summary() {
    List<Source> src = new ArrayList<>(sources.values());
    src.sort((a, b) -> (b.loginFailed + b.accessDenied) - (a.loginFailed + a.accessDenied));
    List<Err> errs = new ArrayList<>(errors.values());
    errs.sort((a, b) -> b.count - a.count);
    StringBuilder j = new StringBuilder("{\"sdk\":").append(q("java/" + VERSION))
        .append(",\"from\":").append(q(stamp(from))).append(",\"to\":").append(q(stamp(Instant.now()))).append(",\"counts\":{");
    int i = 0;
    for (String k : KINDS) j.append(i++ > 0 ? "," : "").append(q(k)).append(':').append(counts.get(k));
    j.append("},\"users\":").append(users.size()).append(",\"sources\":[");
    for (i = 0; i < Math.min(10, src.size()); i++) {
      Source s = src.get(i);
      j.append(i > 0 ? "," : "").append("{\"ip\":").append(q(s.ip)).append(",\"loginFailed\":").append(s.loginFailed)
          .append(",\"loginSucceeded\":").append(s.loginSucceeded).append(",\"accessDenied\":").append(s.accessDenied)
          .append(",\"users\":").append(s.users.size()).append('}');
    }
    j.append("],\"errors\":[");
    for (i = 0; i < Math.min(5, errs.size()); i++) {
      Err e = errs.get(i);
      j.append(i > 0 ? "," : "").append("{\"name\":").append(q(e.name)).append(",\"message\":").append(q(e.message))
          .append(",\"count\":").append(e.count).append(",\"path\":").append(q(e.path)).append('}');
    }
    j.append("],\"samples\":[");
    for (i = 0; i < samples.size(); i++) {
      Sample s = samples.get(i);
      j.append(i > 0 ? "," : "").append("{\"at\":").append(q(s.at)).append(",\"kind\":").append(q(s.kind)).append(",\"ip\":").append(q(s.ip))
          .append(",\"path\":").append(q(s.path)).append(",\"status\":").append(s.status).append('}');
    }
    return j.append("]}").toString();
  }

  /** Sends what has been seen since the last send. Returns Lucent Shield's answer, or null when nothing was sent or it failed. */
  public String flush() {
    String body;
    synchronized (this) {
      if (!enabled) return null;
      boolean seen = false;
      for (int v : counts.values()) if (v > 0) seen = true;
      if (!seen) return null;
      body = summary();
      reset();
    }
    try {
      HttpRequest req = HttpRequest.newBuilder(URI.create(url + "/api/v1/sdk/events")).timeout(Duration.ofSeconds(10))
          .header("content-type", "application/json").header("authorization", "Bearer " + key)
          .header("user-agent", "lucent-shield-java/" + VERSION)
          .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
      HttpResponse<String> r = client.send(req, HttpResponse.BodyHandlers.ofString());
      if (r.statusCode() == 401) { System.err.println("lucent-shield: the app key was refused; events will not be sent. Make a new key in Lucent Shield."); close(); }
      return r.statusCode() == 200 ? r.body() : null;
    } catch (Exception e) {
      if (e instanceof InterruptedException) Thread.currentThread().interrupt();
      return null;
    }
  }

  /** Stops sending. Call flush() first if you want the last events sent. */
  @Override public void close() { enabled = false; if (timer != null) timer.shutdownNow(); }
}
