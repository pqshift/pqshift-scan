// pqshift repo-as-client harness for Java (run under `pqprobe observe`).
//
// Usage: java [-cp <repo classpath>] PqshiftHarness.java [ENTRY]
//
// ENTRY uses the VerificationTarget format "<repo-relative path>#<symbol>":
//
//   src/main/java/com/acme/Tls.java#Tls.clientContext   static or instance method, no parameters
//   src/main/java/com/acme/Tls.java#Tls.CONTEXT          a field
//   src/main/java/com/acme/Tls.java                      class-level code: the class's TLS fields
//
// The symbol may give an SSLContext, SSLParameters or java.net.http.HttpClient. Instance members
// use a no-argument constructor. If the class is not on the classpath (no build step ran), the
// harness compiles it from source with the JDK compiler. The legacy "com.acme.Tls#method" form is
// still accepted.
//
// The harness keeps the repo's provider and named groups (SSLParameters.getNamedGroups, plus any
// -Djdk.tls.namedGroups the JVM was started with) and only swaps trust for the observer's CA.
// Without an entry it proves the JDK's defaults. JDK hybrid TLS (JEP 527) needs JDK 27+, a JDK 25
// update with the backport (Temurin 25.0.5+), or BCJSSE.
import java.io.FileInputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.*;
import javax.tools.ToolProvider;

public class PqshiftHarness {
  static SSLContext repoCtx;
  static SSLParameters repoParams;

  static void fail(String msg) {
    System.err.println("pqshift: " + msg);
    System.exit(1);
  }

  public static void main(String[] args) throws Exception {
    String entry = args.length > 0 ? args[0] : "";
    if (!entry.isEmpty()) load(entry);
    if (repoCtx == null) repoCtx = SSLContext.getDefault();
    if (repoParams == null) repoParams = repoCtx.getDefaultSSLParameters();

    KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
    ks.load(null, null);
    try (var in = new FileInputStream(System.getenv("PQSHIFT_CA_FILE"))) {
      ks.setCertificateEntry("pqshift", CertificateFactory.getInstance("X.509").generateCertificate(in));
    }
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(ks);
    String protocol = "Default".equals(repoCtx.getProtocol()) ? "TLS" : repoCtx.getProtocol();
    SSLContext ctx = SSLContext.getInstance(protocol, repoCtx.getProvider());
    ctx.init(null, tmf.getTrustManagers(), null);

    for (String var : new String[] {"PQSHIFT_PQ_ADDR", "PQSHIFT_CLASSIC_ADDR"}) {
      String addr = System.getenv(var);
      if (addr == null || addr.isEmpty()) continue;
      int i = addr.lastIndexOf(':');
      try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(addr.substring(0, i), Integer.parseInt(addr.substring(i + 1)))) {
        SSLParameters p = ctx.getDefaultSSLParameters();
        if (repoParams.getNamedGroups() != null) p.setNamedGroups(repoParams.getNamedGroups());
        if (repoParams.getProtocols() != null) p.setProtocols(repoParams.getProtocols());
        p.setServerNames(List.of(new SNIHostName(System.getenv("PQSHIFT_SERVER_NAME"))));
        s.setSSLParameters(p);
        s.setSoTimeout(10_000);
        s.startHandshake();
        s.getInputStream().read();
        System.err.println("pqshift: connected to " + addr + " (" + s.getSession().getProtocol() + ")");
      } catch (Exception e) {
        System.err.println("pqshift: dial " + addr + ": " + e);
      }
    }
  }

  static void load(String entry) throws Exception {
    int hash = entry.indexOf('#');
    String left = hash < 0 ? entry : entry.substring(0, hash);
    String symbol = hash < 0 ? "" : entry.substring(hash + 1);
    Class<?> cls;
    String member;
    if (left.endsWith(".java") || left.contains("/")) {
      Path src = Path.of(left);
      if (!Files.exists(src)) fail("entry file " + left + " not found");
      String pkg = "";
      Matcher m = Pattern.compile("(?m)^\\s*package\\s+([\\w.]+)\\s*;").matcher(Files.readString(src));
      if (m.find()) pkg = m.group(1);
      String fileClass = src.getFileName().toString().replaceFirst("\\.java$", "");
      String className = fileClass;
      member = "";
      if (!symbol.isEmpty()) {
        int dot = symbol.lastIndexOf('.');
        if (dot < 0) member = symbol; // "method" in the file's main class
        else { className = symbol.substring(0, dot); member = symbol.substring(dot + 1); }
      }
      String fqcn = (pkg.isEmpty() ? "" : pkg + ".") + className;
      cls = loadClass(fqcn, src, pkg);
    } else {
      cls = Class.forName(left); // legacy com.acme.Tls#method
      member = symbol;
    }

    if (member.isEmpty()) {
      for (Field f : cls.getDeclaredFields()) {
        if (!Modifier.isStatic(f.getModifiers())) continue;
        f.setAccessible(true);
        if (accept(f.get(null))) {
          System.err.println("pqshift: using " + cls.getName() + "." + f.getName());
          return;
        }
      }
      fail("no static SSLContext, SSLParameters or HttpClient field in " + cls.getName() + "; name a method with " + entry + "#Class.method");
    }

    Object value = null;
    Member found = null;
    for (Method meth : cls.getDeclaredMethods()) {
      if (meth.getName().equals(member) && meth.getParameterCount() == 0) {
        meth.setAccessible(true);
        value = meth.invoke(Modifier.isStatic(meth.getModifiers()) ? null : instance(cls), new Object[0]);
        found = meth;
        break;
      }
    }
    if (found == null) {
      try {
        Field f = cls.getDeclaredField(member);
        f.setAccessible(true);
        value = f.get(Modifier.isStatic(f.getModifiers()) ? null : instance(cls));
        found = f;
      } catch (NoSuchFieldException e) {
        fail(cls.getName() + "." + member + " not found (methods must take no parameters)");
      }
    }
    if (!accept(value)) fail(entry + " did not give an SSLContext, SSLParameters or HttpClient");
  }

  static Object instance(Class<?> cls) throws Exception {
    try {
      Constructor<?> c = cls.getDeclaredConstructor();
      c.setAccessible(true);
      return c.newInstance();
    } catch (NoSuchMethodException e) {
      fail(cls.getName() + " has no no-argument constructor; use a static method");
      return null;
    }
  }

  static boolean accept(Object v) {
    if (v instanceof SSLContext c) { repoCtx = c; return true; }
    if (v instanceof SSLParameters p) { repoParams = p; return true; }
    if (v instanceof java.net.http.HttpClient h) {
      repoCtx = h.sslContext();
      repoParams = h.sslParameters();
      return true;
    }
    return false;
  }

  /** Load from the classpath, else compile the source tree (no build step needed for simple repos). */
  static Class<?> loadClass(String fqcn, Path src, String pkg) throws Exception {
    try {
      return Class.forName(fqcn);
    } catch (ClassNotFoundException ignored) {
      // fall through
    }
    Path root = src.toAbsolutePath().getParent();
    for (int i = 0; !pkg.isEmpty() && i < pkg.split("\\.").length; i++) root = root.getParent();
    Path out = Files.createTempDirectory("pqshift-classes");
    var javac = ToolProvider.getSystemJavaCompiler();
    if (javac == null) fail(fqcn + " is not on the classpath and no JDK compiler is available");
    List<String> a = new ArrayList<>(List.of("-d", out.toString(), "-sourcepath", root.toString(), "-proc:none", "-nowarn"));
    String cp = System.getProperty("java.class.path");
    if (cp != null && !cp.isEmpty()) { a.add("-cp"); a.add(cp); }
    a.add(src.toString());
    System.err.println("pqshift: compiling " + src + " (class not on the classpath)");
    if (javac.run(null, null, null, a.toArray(new String[0])) != 0) fail("could not compile " + src);
    var loader = new URLClassLoader(new URL[] {out.toUri().toURL()}, PqshiftHarness.class.getClassLoader());
    return Class.forName(fqcn, true, loader);
  }
}
