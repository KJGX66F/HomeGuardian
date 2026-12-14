package com.kjgx.homeguardian;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * 住宅守护 · 全机接管 VpnService（v31）
 *
 * 链路真通后 Go 核心置 vpnWant，MainActivity 弹系统 VPN 权限并启动本
 * 服务：Builder 建 TUN（172.19.0.1/30、DNS 172.19.0.2、MTU 1280、
 * 默认路由 v4+v6），把 TUN fd 经 Unix socket 发给 Go 核心，Go 重启
 * Mihomo 内核以 fd 3 继承（tun.file-descriptor: 3）接管流量走智能分流。
 *
 * 自家 App 用 addDisallowedApplication 排除在 VPN 之外：Go 与内核子
 * 进程同 uid，出站直接走物理网络，天然防环路（等效逐 socket protect）。
 *
 * 保活：前台服务常驻通知显示连接状态；轮询面板状态，vpnWant 变 false
 * （断开/退出/一键恢复）或面板进程消失时自停拆除 TUN 恢复网络。
 */
public class GuardianVpnService extends VpnService {

    static volatile boolean running = false;
    static final String ACTION_STOP = "com.kjgx.homeguardian.STOP_VPN";
    private static final String CHANNEL_ID = "fvg_node_service";
    private static final int NOTIF_ID = 8767;

    private ParcelFileDescriptor tun;
    private volatile boolean stopPoll;
    private Thread poller;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // v32 完整退出/断开：显式 STOP 立即拆 TUN，不等轮询猜测
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopPoll = true;
            teardown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (tun != null) return START_STICKY;
        try {
            // v44 usque 引擎：TUN 地址必须用账户分配的 IPv4/IPv6（服务端
            // 按分配地址收包，172.19 假地址会被丢弃），从面板状态接口取；
            // DNS 1.1.1.1 经隧道解析（无 Mihomo DNS 劫持了）。
            String status = fetchStatus();
            String warpV4 = stripPrefix(extractJsonString(status, "warpV4"));
            // v45 真流量修复：不再加 IPv6 地址/默认路由。v44 真机
            // Chrome 卡 Cloudflare 验证打不开站：v6 出口黑洞让
            // Happy Eyeballs 卡住。全局只走 IPv4，DNS 经隧道解析，
            // 泵里另丢 UDP443(QUIC) 逼回退 TCP、钳 TCP MSS 防大包黑洞。
            Builder b = new Builder()
                    .setSession("住宅守护")
                    .setMtu(1280)
                    .setBlocking(true)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("1.0.0.1");
            if (warpV4 != null && warpV4.length() > 0) {
                b.addAddress(warpV4, 32);
            } else {
                b.addAddress("172.16.0.2", 32);
            }
            try {
                b.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {
            }
            // v46 信息发不出：全局 TUN 把国内消息应用塞进 WARP 隧道，
            // 国内服务对境外出口不友好。智能分流默认下国内消息/支付
            // 类 App 直连绕过 VPN（装了才排除，没装忽略）。
            String[] bypass = {
                "com.tencent.mm",        // 微信
                "com.tencent.mobileqq",  // QQ
                "com.alibaba.android.rimet", // 钉钉
                "com.ss.android.lark",   // 飞书
                "com.eg.android.AlipayGphone", // 支付宝
                "com.taobao.taobao",     // 淘宝
            };
            for (String pkg : bypass) {
                try { b.addDisallowedApplication(pkg); }
                catch (PackageManager.NameNotFoundException ignored) {}
            }
            tun = b.establish();
        } catch (Exception e) {
            tun = null;
        }
        if (tun == null) {
            sendByteToGo((byte) 'D');
            stopSelf();
            return START_NOT_STICKY;
        }
        running = true;
        startForegroundCompat();
        if (!sendFdToGo()) {
            // fd 没送到 Go 核心：拆掉 TUN 防黑洞流量，Go 侧超时回退端口模式
            teardown();
            stopSelf();
            return START_NOT_STICKY;
        }
        startPoller();
        return START_STICKY;
    }

    private void startForegroundCompat() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "节点服务", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("住宅守护在手机本机运行的节点服务");
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(this, 1, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_launcher_foreground)
                .setContentTitle("住宅守护 · 全机接管已开启")
                .setContentText("所有 App 走 WARP 隧道 · 点按打开面板")
                .setOngoing(true)
                .setContentIntent(pi)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, n);
        }
    }

    /** 轮询面板：vpnWant 变 false 或面板进程消失就自停拆 TUN。 */
    private void startPoller() {
        stopPoll = false;
        poller = new Thread(new Runnable() {
            @Override
            public void run() {
                int dead = 0;
                while (!stopPoll) {
                    try {
                        Thread.sleep(1000); // v32：1 秒轮询，断开后 VPN 图标尽快消失
                    } catch (InterruptedException e) {
                        return;
                    }
                    String status = fetchStatus();
                    if (status == null) {
                        if (++dead >= 3) break; // 面板进程已退出，拆 TUN 恢复网络
                        continue;
                    }
                    dead = 0;
                    if (!status.contains("\"vpnWant\":true")) break;
                }
                if (!stopPoll) {
                    teardown();
                    stopSelf();
                }
            }
        }, "vpn-poller");
        poller.start();
    }

    private String fetchStatus() {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(PanelService.PANEL_BASE + "/api/guardian/status").openConnection();
            c.setConnectTimeout(800);
            c.setReadTimeout(1500);
            InputStream in = c.getInputStream();
            byte[] buf = new byte[65536];
            int total = 0, n;
            while (total < buf.length && (n = in.read(buf, total, buf.length - total)) != -1) {
                total += n;
            }
            in.close();
            return new String(buf, 0, total, "UTF-8");
        } catch (Exception e) {
            return null;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    /** 分配地址可能带 /32 前缀，addAddress 只认纯地址。 */
    private String stripPrefix(String s) {
        if (s == null) return null;
        int i = s.indexOf('/');
        return i > 0 ? s.substring(0, i) : s.trim();
    }

    /** 从状态 JSON 里粗取字符串字段（只取 warpV4 分配地址）。 */
    private String extractJsonString(String json, String key) {
        if (json == null) return null;
        String needle = "\"" + key + "\":\"";
        int i = json.indexOf(needle);
        if (i < 0) return null;
        int start = i + needle.length();
        int end = json.indexOf('"', start);
        if (end <= start) return null;
        return json.substring(start, end);
    }

    private File fdSocketFile() {
        return new File(getFilesDir(), "guardian/vpn-fd.sock");
    }

    private boolean sendFdToGo() {
        LocalSocket s = null;
        try {
            s = new LocalSocket();
            s.connect(new LocalSocketAddress(fdSocketFile().getAbsolutePath(),
                    LocalSocketAddress.Namespace.FILESYSTEM));
            s.setFileDescriptorsForSend(new java.io.FileDescriptor[]{tun.getFileDescriptor()});
            OutputStream out = s.getOutputStream();
            out.write('F');
            out.flush();
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            if (s != null) {
                try { s.close(); } catch (Exception ignored) {}
            }
        }
    }

    private void sendByteToGo(byte b) {
        LocalSocket s = null;
        try {
            s = new LocalSocket();
            s.connect(new LocalSocketAddress(fdSocketFile().getAbsolutePath(),
                    LocalSocketAddress.Namespace.FILESYSTEM));
            OutputStream out = s.getOutputStream();
            out.write(b);
            out.flush();
        } catch (Exception ignored) {
        } finally {
            if (s != null) {
                try { s.close(); } catch (Exception ignored) {}
            }
        }
    }

    private synchronized void teardown() {
        running = false;
        if (tun != null) {
            try { tun.close(); } catch (Exception ignored) {}
            tun = null;
        }
        try { stopForeground(true); } catch (Exception ignored) {}
    }

    @Override
    public void onRevoke() {
        // 用户在系统设置里关掉 VPN 或别的 VPN 顶替：干净拆除
        stopPoll = true;
        teardown();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopPoll = true;
        if (poller != null) poller.interrupt();
        teardown();
        super.onDestroy();
    }
}
