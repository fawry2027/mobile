package com.fawry.routercontrol;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * HTTP/HTTPS client for talking to a router on the local network only.
 * Routers use self-signed certificates, so verification is skipped, but ONLY
 * for private LAN addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x).
 */
@CapacitorPlugin(name = "RouterHttp")
public class RouterHttpPlugin extends Plugin {

    private static final Pattern LAN = Pattern.compile("^(192\\.168\\.\\d+\\.\\d+|10\\.\\d+\\.\\d+\\.\\d+|172\\.(1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+)$");

    @PluginMethod
    public void request(final PluginCall call) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    String u = call.getString("url");
                    String method = call.getString("method", "GET");
                    String body = call.getString("body");
                    int timeout = call.getInt("timeout", 8000);
                    URL url = new URL(u);
                    if (!LAN.matcher(url.getHost()).matches()) {
                        call.reject("مسموح بالاتصال بعناوين الشبكة المحلية فقط");
                        return;
                    }
                    HttpURLConnection c = (HttpURLConnection) url.openConnection();
                    if (c instanceof HttpsURLConnection) {
                        HttpsURLConnection s = (HttpsURLConnection) c;
                        TrustManager[] tm = new TrustManager[]{new X509TrustManager() {
                            public void checkClientTrusted(X509Certificate[] x, String a) {}
                            public void checkServerTrusted(X509Certificate[] x, String a) {}
                            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                        }};
                        SSLContext ctx = SSLContext.getInstance("TLS");
                        ctx.init(null, tm, new SecureRandom());
                        s.setSSLSocketFactory(ctx.getSocketFactory());
                        s.setHostnameVerifier(new HostnameVerifier() {
                            public boolean verify(String h, SSLSession ss) { return true; }
                        });
                    }
                    c.setConnectTimeout(timeout);
                    c.setReadTimeout(timeout);
                    c.setInstanceFollowRedirects(false);
                    c.setRequestMethod(method);
                    JSObject hd = call.getObject("headers");
                    if (hd != null) {
                        Iterator<String> it = hd.keys();
                        while (it.hasNext()) {
                            String k = it.next();
                            c.setRequestProperty(k, hd.getString(k));
                        }
                    }
                    if (body != null && !"GET".equals(method)) {
                        c.setDoOutput(true);
                        OutputStream os = c.getOutputStream();
                        os.write(body.getBytes("UTF-8"));
                        os.close();
                    }
                    int code = c.getResponseCode();
                    InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
                    ByteArrayOutputStream bo = new ByteArrayOutputStream();
                    if (in != null) {
                        byte[] buf = new byte[8192];
                        int n;
                        while ((n = in.read(buf)) > 0 && bo.size() < 600000) bo.write(buf, 0, n);
                        in.close();
                    }
                    JSObject res = new JSObject();
                    res.put("status", code);
                    res.put("text", bo.toString("UTF-8"));
                    JSObject hs = new JSObject();
                    JSArray cookies = new JSArray();
                    for (Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) {
                        if (e.getKey() == null) continue;
                        if (e.getKey().equalsIgnoreCase("set-cookie")) {
                            for (String v : e.getValue()) cookies.put(v);
                        } else {
                            hs.put(e.getKey().toLowerCase(), e.getValue().get(0));
                        }
                    }
                    res.put("headers", hs);
                    res.put("setCookies", cookies);
                    call.resolve(res);
                } catch (Exception ex) {
                    call.reject(ex.getClass().getSimpleName() + ": " + ex.getMessage());
                }
            }
        }).start();
    }
}
