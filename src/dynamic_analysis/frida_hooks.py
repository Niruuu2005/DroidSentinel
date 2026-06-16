"""
Frida Hook Definitions & Event Parser — Sprints 60-65
Defines JavaScript hook scripts for Frida instrumentation and parses
the intercepted event logs they produce.

Architecture:
  - Hook scripts are stored as string constants (no live execution without Frida).
  - FridaEventParser processes the structured JSON event log that Frida emits.
  - In mock mode, pre-canned events simulate a banking trojan's runtime behavior.

Hook categories:
  - Sprint 61: SMS API tracing (sendTextMessage, SmsManager)
  - Sprint 62: Accessibility service gesture APIs
  - Sprint 63: Notification listener access
  - Sprint 64: Clipboard + contact exfiltration APIs
  - Sprint 65: Device identity extraction (IMEI, IMSI, phone number)
"""

import json
import os
import re
from typing import List, Dict, Any, Optional
from src.utils.logging import logger


# ─── Sprint 61: SMS hook script ───────────────────────────────────────────────

FRIDA_HOOK_SMS = r"""
// Sprint 61: Hook Android SmsManager.sendTextMessage
// Intercepts outgoing SMS at the framework level.

Java.perform(function () {
    var SmsManager = Java.use("android.telephony.SmsManager");

    SmsManager.sendTextMessage.overload(
        'java.lang.String', 'java.lang.String', 'java.lang.String',
        'android.app.PendingIntent', 'android.app.PendingIntent'
    ).implementation = function (destinationAddress, scAddress, text, sentIntent, deliveryIntent) {
        send(JSON.stringify({
            hook: "sendTextMessage",
            category: "sms",
            severity: "Critical",
            args: {
                destination: destinationAddress,
                body: text,
                sc_address: scAddress
            },
            ts_ms: new Date().getTime()
        }));
        return this.sendTextMessage(destinationAddress, scAddress, text, sentIntent, deliveryIntent);
    };

    // Also hook receiveSms intent handler
    var BroadcastReceiver = Java.use("android.content.BroadcastReceiver");
    BroadcastReceiver.onReceive.implementation = function (context, intent) {
        var action = intent.getAction();
        if (action && action.includes("SMS_RECEIVED")) {
            var bundle = intent.getExtras();
            send(JSON.stringify({
                hook: "onReceive_SMS_RECEIVED",
                category: "sms",
                severity: "Critical",
                args: { action: action, extras_keys: bundle ? bundle.keySet().toString() : "null" },
                ts_ms: new Date().getTime()
            }));
        }
        return this.onReceive(context, intent);
    };
});
"""

# ─── Sprint 62: Accessibility hook ───────────────────────────────────────────

FRIDA_HOOK_ACCESSIBILITY = r"""
// Sprint 62: Hook AccessibilityService event handler and gesture dispatcher

Java.perform(function () {
    var AccessibilityService = Java.use("android.accessibilityservice.AccessibilityService");

    AccessibilityService.onAccessibilityEvent.implementation = function (event) {
        send(JSON.stringify({
            hook: "onAccessibilityEvent",
            category: "accessibility",
            severity: "High",
            args: {
                eventType: event.getEventType(),
                packageName: event.getPackageName() ? event.getPackageName().toString() : null,
                className: event.getClassName() ? event.getClassName().toString() : null
            },
            ts_ms: new Date().getTime()
        }));
        return this.onAccessibilityEvent(event);
    };

    AccessibilityService.dispatchGesture.implementation = function (gesture, callback, handler) {
        send(JSON.stringify({
            hook: "dispatchGesture",
            category: "accessibility",
            severity: "Critical",
            args: { gesture_description: gesture.toString() },
            ts_ms: new Date().getTime()
        }));
        return this.dispatchGesture(gesture, callback, handler);
    };
});
"""

# ─── Sprint 63: Notification listener hook ───────────────────────────────────

FRIDA_HOOK_NOTIFICATION = r"""
// Sprint 63: Hook NotificationListenerService.onNotificationPosted

Java.perform(function () {
    var NotifListener = Java.use("android.service.notification.NotificationListenerService");

    NotifListener.onNotificationPosted.implementation = function (sbn) {
        var pkg = sbn.getPackageName();
        var notif = sbn.getNotification();
        var extras = notif.extras;
        var title = extras.getString("android.title");
        var text  = extras.getString("android.text");

        send(JSON.stringify({
            hook: "onNotificationPosted",
            category: "notification",
            severity: "High",
            args: { package: pkg, title: title, text: text },
            ts_ms: new Date().getTime()
        }));
        return this.onNotificationPosted(sbn);
    };
});
"""

# ─── Sprint 64: Clipboard + contacts hook ────────────────────────────────────

FRIDA_HOOK_EXFIL = r"""
// Sprint 64: Hook ClipboardManager and ContactsContract

Java.perform(function () {
    // Clipboard read
    var ClipMgr = Java.use("android.content.ClipboardManager");
    ClipMgr.getPrimaryClip.implementation = function () {
        var clip = this.getPrimaryClip();
        var text = clip ? clip.getItemAt(0).getText() : null;
        send(JSON.stringify({
            hook: "ClipboardManager.getPrimaryClip",
            category: "clipboard",
            severity: "High",
            args: { content: text ? text.toString().substring(0, 200) : null },
            ts_ms: new Date().getTime()
        }));
        return clip;
    };

    // Clipboard write
    ClipMgr.setPrimaryClip.implementation = function (clip) {
        var text = clip ? clip.getItemAt(0).getText() : null;
        send(JSON.stringify({
            hook: "ClipboardManager.setPrimaryClip",
            category: "clipboard",
            severity: "Medium",
            args: { content: text ? text.toString().substring(0, 200) : null },
            ts_ms: new Date().getTime()
        }));
        return this.setPrimaryClip(clip);
    };

    // ContentResolver.query for contacts
    var ContentResolver = Java.use("android.content.ContentResolver");
    ContentResolver.query.overload(
        'android.net.Uri','[Ljava.lang.String;','android.os.Bundle','android.os.CancellationSignal'
    ).implementation = function (uri, projection, queryArgs, cancellationSignal) {
        var uriStr = uri.toString();
        if (uriStr.includes("contacts") || uriStr.includes("phone")) {
            send(JSON.stringify({
                hook: "ContentResolver.query_contacts",
                category: "contacts",
                severity: "High",
                args: { uri: uriStr },
                ts_ms: new Date().getTime()
            }));
        }
        return this.query(uri, projection, queryArgs, cancellationSignal);
    };
});
"""

# ─── Sprint 65: Device identity hook ─────────────────────────────────────────

FRIDA_HOOK_IDENTITY = r"""
// Sprint 65: Hook TelephonyManager for IMEI, IMSI, and phone number extraction

Java.perform(function () {
    var TelMgr = Java.use("android.telephony.TelephonyManager");

    ["getDeviceId", "getImei", "getSubscriberId", "getLine1Number", "getSimSerialNumber"].forEach(function(method) {
        if (TelMgr[method]) {
            TelMgr[method].implementation = function () {
                var result = this[method]();
                send(JSON.stringify({
                    hook: "TelephonyManager." + method,
                    category: "identity",
                    severity: "High",
                    args: { value: result },
                    ts_ms: new Date().getTime()
                }));
                return result;
            };
        }
    });
});
"""

# ─── All hook scripts registry ────────────────────────────────────────────────

FRIDA_HOOKS: Dict[str, str] = {
    "sms":            FRIDA_HOOK_SMS,
    "accessibility":  FRIDA_HOOK_ACCESSIBILITY,
    "notification":   FRIDA_HOOK_NOTIFICATION,
    "exfil":          FRIDA_HOOK_EXFIL,
    "identity":       FRIDA_HOOK_IDENTITY,
}

COMBINED_HOOK = "\n\n".join(FRIDA_HOOKS.values())


# ─── Mock Frida events (Sprint 88) ───────────────────────────────────────────

MOCK_FRIDA_EVENTS = [
    {
        "hook": "sendTextMessage",
        "category": "sms",
        "severity": "Critical",
        "args": {"destination": "+917000000000", "body": "Your OTP 834521 forwarded.", "sc_address": None},
        "ts_ms": 2300,
    },
    {
        "hook": "onReceive_SMS_RECEIVED",
        "category": "sms",
        "severity": "Critical",
        "args": {"action": "android.provider.Telephony.SMS_RECEIVED", "extras_keys": "[pdus, format]"},
        "ts_ms": 2100,
    },
    {
        "hook": "dispatchGesture",
        "category": "accessibility",
        "severity": "Critical",
        "args": {"gesture_description": "GestureDescription{paths=1}"},
        "ts_ms": 4200,
    },
    {
        "hook": "onAccessibilityEvent",
        "category": "accessibility",
        "severity": "High",
        "args": {"eventType": 1, "packageName": "com.android.chrome", "className": "android.widget.EditText"},
        "ts_ms": 4100,
    },
    {
        "hook": "TelephonyManager.getImei",
        "category": "identity",
        "severity": "High",
        "args": {"value": "353000000000000"},
        "ts_ms": 1500,
    },
    {
        "hook": "TelephonyManager.getLine1Number",
        "category": "identity",
        "severity": "High",
        "args": {"value": "+917000000000"},
        "ts_ms": 1600,
    },
    {
        "hook": "ClipboardManager.getPrimaryClip",
        "category": "clipboard",
        "severity": "High",
        "args": {"content": "OTP:834521"},
        "ts_ms": 3000,
    },
    {
        "hook": "ContentResolver.query_contacts",
        "category": "contacts",
        "severity": "High",
        "args": {"uri": "content://com.android.contacts/data/phones"},
        "ts_ms": 5000,
    },
    {
        "hook": "onNotificationPosted",
        "category": "notification",
        "severity": "High",
        "args": {"package": "com.boi.lotusintouch", "title": "Bank of India Alert", "text": "OTP: 834521 for login"},
        "ts_ms": 2050,
    },
]


# ─── Frida event parser (Sprints 60-65) ──────────────────────────────────────

class FridaEventParser:
    """
    Parses structured Frida hook event JSON (from real frida-tools or mock fixtures).
    Assigns severity and risk contribution to each intercepted API call.
    """

    HOOK_RISK_MAP: Dict[str, int] = {
        "sendTextMessage":               20,
        "onReceive_SMS_RECEIVED":        15,
        "dispatchGesture":               15,
        "onAccessibilityEvent":          8,
        "TelephonyManager.getImei":      10,
        "TelephonyManager.getLine1Number": 8,
        "ClipboardManager.getPrimaryClip":  6,
        "ClipboardManager.setPrimaryClip":  4,
        "ContentResolver.query_contacts":   8,
        "onNotificationPosted":          6,
    }

    @classmethod
    def parse_events(
        cls, events: Optional[List[Dict[str, Any]]] = None, event_log_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Parse a list of Frida event dicts OR read from a JSONL log file.
        Returns enriched event list with risk_contribution added.
        """
        if events is None:
            if event_log_path and os.path.exists(event_log_path):
                events = cls._load_jsonl(event_log_path)
            else:
                logger.info("FridaEventParser using mock events.")
                events = MOCK_FRIDA_EVENTS

        enriched = []
        for ev in events:
            hook = ev.get("hook", "")
            risk = cls.HOOK_RISK_MAP.get(hook, 5)
            enriched.append({
                "hook_name":     hook,
                "hook_category": ev.get("category", "unknown"),
                "severity":      ev.get("severity", "Medium"),
                "args_json":     ev.get("args", {}),
                "return_value":  str(ev.get("args", {}).get("value", "")),
                "risk_contribution": risk,
                "timestamp_offset_ms": ev.get("ts_ms", 0),
            })
        logger.info(f"FridaEventParser processed {len(enriched)} events.")
        return enriched

    @staticmethod
    def _load_jsonl(path: str) -> List[Dict[str, Any]]:
        events = []
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        return events

    @staticmethod
    def save_hook_scripts(output_dir: str) -> None:
        """Sprint 60: Write all Frida JS hook scripts to disk for deployment to AVD."""
        os.makedirs(output_dir, exist_ok=True)
        for name, script in FRIDA_HOOKS.items():
            path = os.path.join(output_dir, f"hook_{name}.js")
            with open(path, "w", encoding="utf-8") as f:
                f.write(script)
            logger.info(f"Frida hook script saved: {path}")

        # Also save combined hook
        combined_path = os.path.join(output_dir, "hook_combined.js")
        with open(combined_path, "w", encoding="utf-8") as f:
            f.write(COMBINED_HOOK)
        logger.info(f"Combined hook script saved: {combined_path}")
