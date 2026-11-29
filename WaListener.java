package org.guba.whatsguard;

import android.app.Notification;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * GUBA WhatsApp Guard - notification listener.
 *
 * It only reacts to notifications posted by WhatsApp and WhatsApp Business. For each one it appends a single
 * JSON line {t, pkg, title, text, group} to wa_inbox.jsonl in the app's PRIVATE storage. Nothing is sent
 * anywhere. The Python side reads, classifies and removes the lines.
 */
public class WaListener extends NotificationListenerService {
    private static final String FILE_NAME = "wa_inbox.jsonl";
    private static final long MAX_BYTES = 300 * 1024; // stop collecting if the app has not read for a long time
    private static final Object LOCK = new Object();

    private static boolean isWhatsApp(String pkg) {
        return "com.whatsapp".equals(pkg) || "com.whatsapp.w4b".equals(pkg);
    }

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.toString();
    }

    private static String clip(CharSequence cs, int max) {
        if (cs == null) {
            return "";
        }
        String s = cs.toString();
        return s.length() > max ? s.substring(0, max) : s;
    }

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        try {
            if (sbn == null || !isWhatsApp(sbn.getPackageName())) {
                return;
            }
            Notification n = sbn.getNotification();
            if (n == null || n.extras == null) {
                return;
            }
            if ((n.flags & Notification.FLAG_GROUP_SUMMARY) != 0) {
                return;
            }
            Bundle ex = n.extras;
            String title = clip(ex.getCharSequence(Notification.EXTRA_TITLE), 160);
            CharSequence body = ex.getCharSequence(Notification.EXTRA_BIG_TEXT);
            if (body == null) {
                body = ex.getCharSequence(Notification.EXTRA_TEXT);
            }
            String text = clip(body, 1200);
            if (text.isEmpty() && title.isEmpty()) {
                return;
            }
            boolean group = ex.getBoolean("android.isGroupConversation");
            String line = "{\"t\":" + System.currentTimeMillis() + ",\"pkg\":\"" + esc(sbn.getPackageName())
                    + "\",\"title\":\"" + esc(title) + "\",\"text\":\"" + esc(text) + "\",\"group\":"
                    + (group ? "true" : "false") + "}\n";
            synchronized (LOCK) {
                File f = new File(getFilesDir(), FILE_NAME);
                if (f.exists() && f.length() > MAX_BYTES) {
                    return;
                }
                FileOutputStream out = new FileOutputStream(f, true);
                try {
                    out.write(line.getBytes(StandardCharsets.UTF_8));
                } finally {
                    out.close();
                }
            }
        } catch (Throwable ignored) {
            // never crash the listener
        }
    }
}
