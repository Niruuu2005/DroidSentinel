import os
import zipfile
import xml.etree.ElementTree as ET
import hashlib
from typing import Dict, Any, List, Optional
from androguard.core.apk import APK
from src.utils.logging import logger

# Constants for Permission Risk Mapping (Sprint 17-19)
PERMISSION_RISK_MAP = {
    # Critical Permissions
    "android.permission.READ_SMS": "critical",
    "android.permission.RECEIVE_SMS": "critical",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "critical",
    # High Permissions
    "android.permission.SEND_SMS": "high",
    "android.permission.SYSTEM_ALERT_WINDOW": "high",
    "android.permission.RECORD_AUDIO": "high",
    "android.permission.CAMERA": "high",
    "android.permission.REQUEST_INSTALL_PACKAGES": "high",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": "high",
    # Medium Permissions
    "android.permission.READ_CONTACTS": "medium",
    "android.permission.READ_PHONE_STATE": "medium",
    "android.permission.CALL_PHONE": "medium",
    "android.permission.ACCESS_FINE_LOCATION": "medium",
    "android.permission.QUERY_ALL_PACKAGES": "medium",
    "android.permission.WRITE_EXTERNAL_STORAGE": "medium",
    "android.permission.READ_EXTERNAL_STORAGE": "medium",
}

class ManifestParser:
    @staticmethod
    def parse(file_path: str) -> Dict[str, Any]:
        """
        Parses Android APK manifest and signature certificate details.
        Uses Androguard for binary APKs, falls back to raw zip xml parser for mock text APKs.
        """
        logger.info(f"Parsing manifest of file: {file_path}")
        
        try:
            # Attempt parsing using Androguard (Sprint 13/14/15/16)
            return ManifestParser._parse_androguard(file_path)
        except Exception as e:
            logger.warning(f"Androguard parsing failed: {e}. Attempting XML fallback parsing...")
            try:
                # Fallback to ZIP + ElementTree XML parser (Sprint 13 fallback)
                return ManifestParser._parse_fallback(file_path)
            except Exception as fe:
                logger.error(f"Fallback parsing also failed: {fe}")
                raise ValueError(f"Failed to parse APK manifest: {fe}")

    @staticmethod
    def _parse_androguard(file_path: str) -> Dict[str, Any]:
        apk = APK(file_path)
        
        # Extract basic package metadata (Sprint 14)
        package_name = apk.get_package()
        app_label = apk.get_app_name()
        version_name = apk.get_androidversion_name()
        version_code = apk.get_androidversion_code()
        
        # Extract SDK configurations (Sprint 15)
        min_sdk = apk.get_min_sdk_version()
        target_sdk = apk.get_target_sdk_version()
        
        # Extract signature certificate (Sprint 16)
        certificate_sha256 = None
        certificate_subject = None
        
        try:
            certs = apk.get_certificates()
            if certs:
                cert = certs[0]
                sha256_fp = cert.sha256_fingerprint
                if isinstance(sha256_fp, bytes):
                    certificate_sha256 = sha256_fp.hex()
                else:
                    certificate_sha256 = str(sha256_fp)
                
                # Subject extraction
                if hasattr(cert, 'subject') and hasattr(cert.subject, 'native'):
                    certificate_subject = ", ".join(f"{k}={v}" for k, v in cert.subject.native.items())
                else:
                    certificate_subject = str(cert.subject)
        except Exception as ce:
            logger.warning(f"Could not extract signature certificates using Androguard: {ce}")

        # Extract Permissions (Sprint 17-19)
        requested_permissions = apk.get_permissions()
        permissions_data = ManifestParser._map_permissions(requested_permissions)

        # Extract components (Sprint 20)
        activities = apk.get_activities()
        services = apk.get_services()
        receivers = apk.get_receivers()
        providers = apk.get_providers()

        # Gather component configurations (Sprint 20/21/22)
        components_list = ManifestParser._extract_components_androguard(apk)

        return {
            "package_name": package_name,
            "app_label": app_label,
            "version_name": version_name,
            "version_code": version_code,
            "min_sdk": str(min_sdk) if min_sdk else None,
            "target_sdk": str(target_sdk) if target_sdk else None,
            "certificate_sha256": certificate_sha256,
            "certificate_subject": certificate_subject,
            "permissions": permissions_data,
            "components": components_list
        }

    @staticmethod
    def _parse_fallback(file_path: str) -> Dict[str, Any]:
        """
        Fallback parser opening mock ZIP and reading text-based AndroidManifest.xml.
        """
        with zipfile.ZipFile(file_path) as z:
            if "AndroidManifest.xml" not in z.namelist():
                raise FileNotFoundError("AndroidManifest.xml not found in Zip file")
                
            manifest_bytes = z.read("AndroidManifest.xml")
            
            try:
                # Try parsing as standard text XML (for synthetic test files)
                manifest_text = manifest_bytes.decode("utf-8")
                root = ET.fromstring(manifest_text)
            except Exception as e:
                # If binary, ET.fromstring fails. Raise so caller knows.
                raise ValueError(f"XML parsing failed: {e}")

        # Package name attribute
        package_name = root.attrib.get("package", "com.example.mock")
        
        # In Android XML, attributes are prefixed with namespace URI.
        android_ns = "{http://schemas.android.com/apk/res/android}"
        
        version_code = root.attrib.get(f"{android_ns}versionCode", "1")
        version_name = root.attrib.get(f"{android_ns}versionName", "1.0")
        
        # Uses SDK version tags
        uses_sdk = root.find("uses-sdk")
        min_sdk = None
        target_sdk = None
        if uses_sdk is not None:
            min_sdk = uses_sdk.attrib.get(f"{android_ns}minSdkVersion")
            target_sdk = uses_sdk.attrib.get(f"{android_ns}targetSdkVersion")

        # Extract app label
        application_node = root.find("application")
        app_label = "Mock App"
        if application_node is not None:
            app_label = application_node.attrib.get(f"{android_ns}label", "Mock App")

        # Extract Permissions
        requested_permissions = []
        for perm in root.findall("uses-permission"):
            name = perm.attrib.get(f"{android_ns}name")
            if name:
                requested_permissions.append(name)
        permissions_data = ManifestParser._map_permissions(requested_permissions)

        # Extract components (Sprint 20/21/22)
        components_list = []
        if application_node is not None:
            for child in application_node:
                # Match activity, service, receiver, provider tags
                tag = child.tag
                if tag in ["activity", "service", "receiver", "provider"]:
                    name = child.attrib.get(f"{android_ns}name", "")
                    exported_str = child.attrib.get(f"{android_ns}exported", "false")
                    
                    # Intent filters check: if intent-filters exist and exported is not specified, default to True
                    has_intent_filter = child.find("intent-filter") is not None
                    is_exported = exported_str.lower() == "true" or (has_intent_filter and exported_str.lower() != "false")
                    
                    # Flags for high-risk component roles
                    is_sms_receiver = False
                    is_boot_receiver = False
                    is_accessibility_service = False
                    
                    # Check intent actions
                    if tag == "receiver" and has_intent_filter:
                        for ifilt in child.findall("intent-filter"):
                            for action in ifilt.findall("action"):
                                action_name = action.attrib.get(f"{android_ns}name", "")
                                if "provider.Telephony.SMS_RECEIVED" in action_name or "android.provider.Telephony.SMS_RECEIVED" in action_name:
                                    is_sms_receiver = True
                                if "intent.action.BOOT_COMPLETED" in action_name or "android.intent.action.BOOT_COMPLETED" in action_name:
                                    is_boot_receiver = True
                                    
                    # Check accessibility service declaration
                    if tag == "service":
                        permission = child.attrib.get(f"{android_ns}permission", "")
                        if permission == "android.permission.BIND_ACCESSIBILITY_SERVICE":
                            is_accessibility_service = True
                    
                    components_list.append({
                        "type": tag,
                        "name": name,
                        "is_exported": is_exported,
                        "is_sms_receiver": is_sms_receiver,
                        "is_boot_receiver": is_boot_receiver,
                        "is_accessibility_service": is_accessibility_service
                    })

        # Return mock signature certificate
        certificate_sha256 = hashlib.sha256(package_name.encode()).hexdigest()
        certificate_subject = f"CN=Mock Signature, O=Mock Org, C=US"

        return {
            "package_name": package_name,
            "app_label": app_label,
            "version_name": version_name,
            "version_code": version_code,
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
            "certificate_sha256": certificate_sha256,
            "certificate_subject": certificate_subject,
            "permissions": permissions_data,
            "components": components_list
        }

    @staticmethod
    def _map_permissions(requested_permissions: List[str]) -> List[Dict[str, Any]]:
        """
        Maps extracted raw permissions to fraud relevance risk profiles (Sprint 17-19).
        """
        mapped = []
        for perm in requested_permissions:
            risk = PERMISSION_RISK_MAP.get(perm, "low")
            
            # Risk details for tagging
            description = f"Requests permission capability: {perm}"
            
            mapped.append({
                "name": perm,
                "risk_level": risk,
                "description": description
            })
        return mapped

    @staticmethod
    def _extract_components_androguard(apk: APK) -> List[Dict[str, Any]]:
        """
        Helper to extract activities, services, receivers, providers and inspect export flags.
        """
        components = []
        
        # Androguard provides raw component lists
        for act in apk.get_activities():
            components.append(ManifestParser._check_component_androguard(apk, "activity", act))
        for srv in apk.get_services():
            components.append(ManifestParser._check_component_androguard(apk, "service", srv))
        for rec in apk.get_receivers():
            components.append(ManifestParser._check_component_androguard(apk, "receiver", rec))
        for prv in apk.get_providers():
            components.append(ManifestParser._check_component_androguard(apk, "provider", prv))
            
        return components

    @staticmethod
    def _check_component_androguard(apk: APK, comp_type: str, name: str) -> Dict[str, Any]:
        """
        Checks details of a single component using Androguard API.
        """
        # Determine if component is exported (Sprint 21)
        # In Androguard, we can find elements in XML to fetch attributes.
        is_exported = False
        is_sms_receiver = False
        is_boot_receiver = False
        is_accessibility_service = False
        
        try:
            # Query XML element for export tag
            element = apk.get_element(comp_type, name)
            if element is not None:
                exported_val = element.get("{http://schemas.android.com/apk/res/android}exported")
                has_filters = len(element.findall("intent-filter")) > 0
                
                if exported_val is not None:
                    is_exported = exported_val.lower() == "true"
                else:
                    # If exported is not explicitly declared, defaults to True if intent-filters are present.
                    is_exported = has_filters
                
                # Check SMS and Boot receiver tags (Sprint 22)
                if comp_type == "receiver" and has_filters:
                    for filt in element.findall("intent-filter"):
                        for action in filt.findall("action"):
                            action_name = action.get("{http://schemas.android.com/apk/res/android}name", "")
                            if "SMS_RECEIVED" in action_name:
                                is_sms_receiver = True
                            if "BOOT_COMPLETED" in action_name:
                                is_boot_receiver = True
                                
                # Check Accessibility service tags (Sprint 22)
                if comp_type == "service":
                    perm = element.get("{http://schemas.android.com/apk/res/android}permission", "")
                    if perm == "android.permission.BIND_ACCESSIBILITY_SERVICE":
                        is_accessibility_service = True
        except Exception:
            pass
            
        return {
            "type": comp_type,
            "name": name,
            "is_exported": is_exported,
            "is_sms_receiver": is_sms_receiver,
            "is_boot_receiver": is_boot_receiver,
            "is_accessibility_service": is_accessibility_service
        }
