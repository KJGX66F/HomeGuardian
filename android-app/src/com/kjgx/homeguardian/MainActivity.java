package com.kjgx.homeguardian;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.DownloadListener;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.JavascriptInterface;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * 住宅守护 · 安卓原型壳（管线抄 FreeNodePanel）
 * 职责：拉前台服务 PanelService、WebView 显示 8766 面板、
 * 拦截 .ovpn/zip 下载存到系统「下载/HomeIPHunter」目录并提示路径。
 * 配 WebChromeClient（FreeNodePanel issue #12 教训），面板 JS 本身不用 confirm/alert。
 */
public class MainActivity extends Activity {

    private static final String PANEL_BASE = "http://127.0.0.1:8766";
    private static final String PANEL_URL = PANEL_BASE + "/";
    private static final int MAX_POLLS = 40;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean vpnPollStop;
    private volatile boolean vpnPrompting;
    private FrameLayout root;
    private WebView webView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        root = new FrameLayout(this);
        setContentView(root);
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            try { requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1001); } catch (Exception ignored) {}
        }
        startFlow();
        startVpnPoller();
    }

    // v31 全机接管：轮询面板状态，Go 核心链路真通后置 vpnWant，
    // 这里弹系统 VPN 权限（prepare），同意后启动 GuardianVpnService
    // 建 TUN 并把 fd 发给 Go；拒绝则发 'D' 让 Go 回退本地端口模式。
    private void startVpnPoller() {
        new Thread(new Runnable() {
            @Override public void run() {
                while (!vpnPollStop) {
                    try { Thread.sleep(1500); } catch (InterruptedException e) { return; }
                    if (vpnPrompting || GuardianVpnService.running) continue;
                    String st = fetchStatusText();
                    if (st != null && st.contains("\"vpnWant\":true")) {
                        vpnPrompting = true;
                        ui.post(new Runnable() { @Override public void run() { requestVpn(); } });
                    }
                }
            }
        }, "vpn-want-poller").start();
    }

    private String fetchStatusText() {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(PANEL_BASE + "/api/guardian/status").openConnection();
            c.setConnectTimeout(800); c.setReadTimeout(1500);
            InputStream in = c.getInputStream();
            byte[] buf = new byte[65536]; int total = 0, n;
            while (total < buf.length && (n = in.read(buf, total, buf.length - total)) != -1) total += n;
            in.close();
            return new String(buf, 0, total, "UTF-8");
        } catch (Exception e) { return null; }
        finally { if (c != null) c.disconnect(); }
    }

    private void requestVpn() {
        try {
            Intent prep = VpnService.prepare(this);
            if (prep == null) {
                startService(new Intent(this, GuardianVpnService.class));
                vpnPrompting = false;
            } else {
                startActivityForResult(prep, 2001);
            }
        } catch (Exception e) {
            vpnPrompting = false;
            sendVpnDenied();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != 2001) return;
        vpnPrompting = false;
        if (resultCode == RESULT_OK) {
            startService(new Intent(this, GuardianVpnService.class));
        } else {
            Toast.makeText(this, "已拒绝 VPN 权限：全机接管未开启，其他 App 不走隧道", Toast.LENGTH_LONG).show();
            sendVpnDenied();
        }
    }

    private void sendVpnDenied() {
        new Thread(new Runnable() { @Override public void run() {
            LocalSocket s = null;
            try {
                s = new LocalSocket();
                s.connect(new LocalSocketAddress(
                        new File(getFilesDir(), "guardian/vpn-fd.sock").getAbsolutePath(),
                        LocalSocketAddress.Namespace.FILESYSTEM));
                OutputStream out = s.getOutputStream();
                out.write('D'); out.flush();
            } catch (Exception ignored) {
            } finally { if (s != null) { try { s.close(); } catch (Exception ignored) {} } }
        }}).start();
    }

    /** v34：BUG 报告存到 下载/HomeGuardian 并弹系统分享，点了必有反应。 */
    private void saveAndShareBug(String text) {
        String fn = "HomeGuardian-BUG-" + new java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US).format(new java.util.Date()) + ".txt";
        String where = null;
        Uri savedUri = null;
        try {
            OutputStream out;
            if (Build.VERSION.SDK_INT >= 29) {
                ContentValues cv = new ContentValues();
                cv.put(MediaStore.Downloads.DISPLAY_NAME, fn);
                cv.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
                cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/HomeGuardian");
                Uri u = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                if (u == null) throw new Exception("无法写入下载目录");
                out = getContentResolver().openOutputStream(u);
                savedUri = u;
                where = "下载/HomeGuardian/" + fn;
            } else {
                File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                if (dir == null) dir = getFilesDir();
                dir = new File(dir, "HomeGuardian");
                if (!dir.exists()) dir.mkdirs();
                File f = new File(dir, fn);
                out = new FileOutputStream(f);
                where = f.getAbsolutePath();
            }
            out.write(text.getBytes("UTF-8"));
            out.close();
        } catch (Exception e) {
            Toast.makeText(this, "保存 BUG 报告失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
        }
        if (where != null) Toast.makeText(this, "BUG 报告已保存到：" + where, Toast.LENGTH_LONG).show();
        try {
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_SUBJECT, "住宅守护 BUG 报告");
            // v46：分享文件 Uri 而不是整段文本，大报告文本分享易失败
            if (savedUri != null) {
                send.putExtra(Intent.EXTRA_STREAM, savedUri);
                send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } else {
                send.putExtra(Intent.EXTRA_TEXT, text);
            }
            startActivity(Intent.createChooser(send, "发送 BUG 报告"));
        } catch (Exception e) {
            Toast.makeText(this, "分享面板打开失败，报告文件已保存，可手动发送", Toast.LENGTH_LONG).show();
        }
    }

    /** v32 完整退出：拆 VPN → 停 PanelService（连带杀 Go/撤通知）→ 关任务 → 结束进程。 */
    private void completeExit() {
        vpnPollStop = true;
        try {
            Intent stop = new Intent(this, GuardianVpnService.class);
            stop.setAction(GuardianVpnService.ACTION_STOP);
            startService(stop);
        } catch (Exception ignored) {}
        try { stopService(new Intent(this, GuardianVpnService.class)); } catch (Exception ignored) {}
        try { stopService(new Intent(this, PanelService.class)); } catch (Exception ignored) {}
        Toast.makeText(this, "住宅守护已完全退出，VPN 已拆除、网络已恢复", Toast.LENGTH_LONG).show();
        finishAndRemoveTask();
        // 给服务拆除留一点时间再结束进程，确保通知/VPN 图标消失
        ui.postDelayed(new Runnable() { @Override public void run() {
            android.os.Process.killProcess(android.os.Process.myPid());
        } }, 600);
    }

    private void startFlow() {
        showLoading("正在启动提取服务…");
        try { startForegroundService(new Intent(this, PanelService.class)); }
        catch (Exception e) { try { startService(new Intent(this, PanelService.class)); } catch (Exception ignored) {} }
        new Thread(new Runnable() { @Override public void run() { pollUntilReady(0); } }).start();
    }

    private void pollUntilReady(final int n) {
        if (panelReachable()) { ui.post(new Runnable() { @Override public void run() { showWeb(); } }); return; }
        if (n >= MAX_POLLS) {
            ui.post(new Runnable() { @Override public void run() {
                showError("提取服务 20 秒内没有响应。\n点下面按钮重试；还不行就把这页截图反馈。");
            }});
            return;
        }
        try { Thread.sleep(500); } catch (InterruptedException ignored) {}
        pollUntilReady(n + 1);
    }

    private boolean panelReachable() {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(PANEL_URL).openConnection();
            c.setConnectTimeout(800); c.setReadTimeout(800); c.setRequestMethod("GET");
            return c.getResponseCode() == 200;
        } catch (Exception e) { return false; } finally { if (c != null) c.disconnect(); }
    }

    private void showLoading(String text) {
        root.removeAllViews(); webView = null;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL); box.setGravity(Gravity.CENTER);
        box.addView(new ProgressBar(this));
        TextView tv = new TextView(this); tv.setText(text); tv.setTextSize(16); tv.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = 24; box.addView(tv, lp);
        root.addView(box, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void showError(String text) {
        root.removeAllViews(); webView = null;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL); box.setPadding(32, 32, 32, 32);
        TextView tv = new TextView(this); tv.setText(text); tv.setTextSize(15); box.addView(tv);
        Button retry = new Button(this); retry.setText("重试");
        retry.setOnClickListener(new View.OnClickListener() { @Override public void onClick(View v) { startFlow(); } });
        box.addView(retry);
        root.addView(box, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    private void showWeb() {
        root.removeAllViews();
        webView = new WebView(this);
        WebSettings s = webView.getSettings();
        s.setUserAgentString(s.getUserAgentString() + " HomeIPHunter-Android");
        s.setJavaScriptEnabled(true); s.setDomStorageEnabled(true);
        s.setUseWideViewPort(true); s.setLoadWithOverviewMode(true);
        webView.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) { return handleUrl(request.getUrl().toString()); }
            @Override public boolean shouldOverrideUrlLoading(WebView view, String url) { return handleUrl(url); }
            @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame() && request.getUrl().toString().startsWith(PANEL_BASE)) {
                    showError("后台服务没有在运行（可能已被系统回收，或你刚点了「退出后台」）。\n点下面按钮重新启动：");
                }
            }
        });
        webView.setDownloadListener(new DownloadListener() {
            @Override public void onDownloadStart(String url, String ua, String cd, String mime, long len) { handleUrl(url); }
        });
        // issue #12 兜底：配 WebChromeClient，JS 弹窗不静默失效
        webView.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onJsAlert(WebView v, String url, String msg, final JsResult r) {
                new AlertDialog.Builder(MainActivity.this).setMessage(msg)
                    .setPositiveButton("确定", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { r.confirm(); } })
                    .setOnCancelListener(new DialogInterface.OnCancelListener() { @Override public void onCancel(DialogInterface d) { r.confirm(); } }).show();
                return true;
            }
            @Override public boolean onJsConfirm(WebView v, String url, String msg, final JsResult r) {
                new AlertDialog.Builder(MainActivity.this).setMessage(msg)
                    .setPositiveButton("确定", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { r.confirm(); } })
                    .setNegativeButton("取消", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { r.cancel(); } })
                    .setOnCancelListener(new DialogInterface.OnCancelListener() { @Override public void onCancel(DialogInterface d) { r.cancel(); } }).show();
                return true;
            }
            @Override public boolean onJsPrompt(WebView v, String url, String msg, String def, final JsPromptResult r) {
                final android.widget.EditText input = new android.widget.EditText(MainActivity.this);
                input.setText(def);
                new AlertDialog.Builder(MainActivity.this).setMessage(msg).setView(input)
                    .setPositiveButton("确定", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { r.confirm(input.getText().toString()); } })
                    .setNegativeButton("取消", new DialogInterface.OnClickListener() { @Override public void onClick(DialogInterface d, int w) { r.cancel(); } })
                    .setOnCancelListener(new DialogInterface.OnCancelListener() { @Override public void onCancel(DialogInterface d) { r.cancel(); } }).show();
                return true;
            }
        });
        // v32 完整退出桥：面板点「退出程序」后调这里，Java 壳拆 VPN、
        // 停后台服务、撤通知、关任务、结束进程——只关页面不叫退出。
        webView.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public void exitApp() {
                ui.post(new Runnable() { @Override public void run() { completeExit(); } });
            }
            // v34 BUG 报告：WebView 里复制点了没反应，改保存文件 + 系统分享。
            @JavascriptInterface
            public void shareBugReport(final String text) {
                ui.post(new Runnable() { @Override public void run() { saveAndShareBug(text); } });
            }
            // v46 真复制：系统剪贴板 + 成功提示（旧版复制按钮其实走分享）
            @JavascriptInterface
            public void copyText(final String text) {
                ui.post(new Runnable() { @Override public void run() {
                    try {
                        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                        cm.setPrimaryClip(ClipData.newPlainText("住宅守护 BUG 报告", text));
                        Toast.makeText(MainActivity.this, "BUG报告已复制（已脱敏），粘贴发送即可", Toast.LENGTH_LONG).show();
                    } catch (Exception e) {
                        Toast.makeText(MainActivity.this, "复制失败，点一键抓取保存文件", Toast.LENGTH_LONG).show();
                    }
                } });
            }
        }, "AndroidBridge");
        root.addView(webView, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        webView.loadUrl(PANEL_URL);
    }

    /** 返回 true 表示已拦截。面板内下载（/api/ovpn、/api/zip）存到下载目录；外链交系统浏览器。 */
    private boolean handleUrl(String url) {
        if (url == null) return true;
        if (url.startsWith(PANEL_BASE + "/api/ovpn") || url.startsWith(PANEL_BASE + "/api/zip")) {
            downloadToDownloads(url);
            return true;
        }
        if (url.startsWith(PANEL_BASE)) return false;
        Uri uri = Uri.parse(url);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme();
        if ("http".equals(scheme) || "https".equals(scheme)) {
            try { startActivity(new Intent(Intent.ACTION_VIEW, uri)); } catch (Exception ignored) {}
            return true;
        }
        return true;
    }

    private String guessFileName(String url, String contentDisposition) {
        if (contentDisposition != null) {
            int i = contentDisposition.indexOf("filename=");
            if (i >= 0) {
                String fn = contentDisposition.substring(i + 9).replace("\"", "").trim();
                if (!fn.isEmpty()) return fn;
            }
        }
        return url.contains("/api/zip") ? "HomeIPHunter-ovpn.zip" : "vpngate.ovpn";
    }

    private void downloadToDownloads(final String url) {
        Toast.makeText(this, "正在下载…", Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override public void run() {
                String result;
                try {
                    HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
                    c.setConnectTimeout(5000); c.setReadTimeout(30000);
                    String fn = guessFileName(url, c.getHeaderField("Content-Disposition"));
                    String mime = fn.endsWith(".zip") ? "application/zip" : "application/x-openvpn-profile";
                    InputStream in = c.getInputStream();
                    OutputStream out;
                    String where;
                    if (Build.VERSION.SDK_INT >= 29) {
                        ContentValues cv = new ContentValues();
                        cv.put(MediaStore.Downloads.DISPLAY_NAME, fn);
                        cv.put(MediaStore.Downloads.MIME_TYPE, mime);
                        cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/HomeIPHunter");
                        Uri u = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                        if (u == null) throw new Exception("无法写入下载目录");
                        out = getContentResolver().openOutputStream(u);
                        where = "下载/HomeIPHunter/" + fn;
                    } else {
                        File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                        if (dir == null) dir = getFilesDir();
                        dir = new File(dir, "HomeIPHunter");
                        if (!dir.exists()) dir.mkdirs();
                        File f = new File(dir, fn);
                        out = new FileOutputStream(f);
                        where = f.getAbsolutePath();
                    }
                    byte[] buf = new byte[8192]; int n;
                    while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                    out.close(); in.close();
                    result = "已保存到：" + where + "\n到 OpenVPN Connect 里导入这个文件即可。";
                } catch (Exception e) {
                    result = "下载失败：" + e.getMessage() + "\n可改用电脑版面板下载，或重试。";
                }
                final String msg = result;
                ui.post(new Runnable() { @Override public void run() { Toast.makeText(MainActivity.this, msg, Toast.LENGTH_LONG).show(); } });
            }
        }).start();
    }

    @Override public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack(); else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        vpnPollStop = true;
        if (webView != null) { webView.destroy(); webView = null; }
        super.onDestroy();
    }
}
