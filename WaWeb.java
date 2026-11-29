package org.guba.whatsguard;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;

/**
 * GUBA WhatsApp Guard - in-app browser for the OFFICIAL WhatsApp Web (web.whatsapp.com).
 *
 * It is a plain WebView on top of the app: WhatsApp itself draws the QR code and the chats. The app never sees the
 * page content, the QR or your messages. Top-level navigation is limited to WhatsApp domains; any other link is
 * handed to the phone's normal browser, so a look-alike page can never load inside this window.
 */
public class WaWeb {
    private static WebView view;
    private static FrameLayout holder;
    private static final String DESKTOP_UA =
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";

    private static boolean allowed(String url) {
        try {
            Uri u = Uri.parse(url);
            String host = u.getHost();
            if (host == null || !"https".equals(u.getScheme())) {
                return false;
            }
            return host.equals("whatsapp.com") || host.endsWith(".whatsapp.com")
                    || host.equals("whatsapp.net") || host.endsWith(".whatsapp.net");
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean isOpen() {
        return view != null;
    }

    public static void open(final Activity act, final String url) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    if (view != null) {
                        return;
                    }
                    WebView wv = new WebView(act);
                    WebSettings s = wv.getSettings();
                    s.setJavaScriptEnabled(true);
                    s.setDomStorageEnabled(true);
                    s.setDatabaseEnabled(true);
                    s.setUserAgentString(DESKTOP_UA);
                    s.setUseWideViewPort(true);
                    s.setLoadWithOverviewMode(true);
                    s.setSupportZoom(true);
                    s.setBuiltInZoomControls(true);
                    s.setDisplayZoomControls(false);
                    s.setAllowFileAccess(false);
                    s.setAllowContentAccess(false);
                    CookieManager.getInstance().setAcceptCookie(true);
                    wv.setWebViewClient(new WebViewClient() {
                        @Override
                        public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                            String target = r.getUrl().toString();
                            if (allowed(target)) {
                                return false;
                            }
                            try {
                                Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(target));
                                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                                act.startActivity(i);
                            } catch (Throwable ignored) {
                                // nothing can open it; stay on the page
                            }
                            return true;
                        }
                    });
                    FrameLayout f = new FrameLayout(act);
                    f.addView(wv, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT));
                    act.addContentView(f, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT));
                    view = wv;
                    holder = f;
                    wv.loadUrl(url);
                } catch (Throwable ignored) {
                    view = null;
                }
            }
        });
    }

    /** Back button: go back inside the page, or close the window. Returns true when it handled the key. */
    public static boolean back(final Activity act) {
        if (view == null) {
            return false;
        }
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (view != null && view.canGoBack()) {
                    view.goBack();
                } else {
                    destroy();
                }
            }
        });
        return true;
    }

    public static void reload(Activity act) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (view != null) {
                    view.reload();
                }
            }
        });
    }

    public static void close(Activity act) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                destroy();
            }
        });
    }

    /** Log out of the web session on this phone: removes cookies and stored page data. */
    public static void clear(Activity act) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                destroy();
                CookieManager.getInstance().removeAllCookies(null);
                CookieManager.getInstance().flush();
                WebStorage.getInstance().deleteAllData();
            }
        });
    }

    private static void destroy() {
        try {
            if (holder != null && holder.getParent() != null) {
                ((ViewGroup) holder.getParent()).removeView(holder);
            }
            if (view != null) {
                CookieManager.getInstance().flush();
                view.destroy();
            }
        } catch (Throwable ignored) {
            // already gone
        } finally {
            view = null;
            holder = null;
        }
    }
}
