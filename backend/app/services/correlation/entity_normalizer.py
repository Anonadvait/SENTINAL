import ipaddress
import re
from typing import Optional, Set, Tuple

# Known public resolvers and shared cloud CDN infrastructure
PUBLIC_RESOLVERS_AND_CDNS: Set[str] = {
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "127.0.0.1",
    "0.0.0.0",
}

# Common benign top-level services and infrastructure domains
COMMON_EXTERNAL_DOMAINS: Set[str] = {
    "google.com",
    "microsoft.com",
    "windowsupdate.com",
    "cloudflare.com",
    "amazonaws.com",
    "amazon.com",
    "github.com",
    "apple.com",
    "digicert.com",
    "akadns.net",
    "akamaitechnologies.com",
    "googleapis.com",
    "azure.com",
    "office.com",
    "live.com",
    "microsoftonline.com",
}

# Generic usernames commonly present across default accounts
GENERIC_USERNAMES: Set[str] = {
    "admin",
    "administrator",
    "root",
    "system",
    "anonymous",
    "guest",
    "user",
    "default",
    "nobody",
    "daemon",
    "localadmin",
    "test",
    "service",
}

# Generic filenames/processes present on almost all standard operating systems
GENERIC_PROCESS_NAMES: Set[str] = {
    "svchost.exe",
    "cmd.exe",
    "powershell.exe",
    "explorer.exe",
    "conhost.exe",
    "taskhostw.exe",
    "rundll32.exe",
    "python.exe",
    "bash",
    "sh",
    "zsh",
    "sudo",
    "systemd",
}

# Generic event types that carry minimal standalone discriminative correlation value
GENERIC_EVENT_TYPES: Set[str] = {
    "AUTHENTICATION_FAILURE",
    "NETWORK_TRAFFIC",
    "PORT_SCAN",
    "GENERIC_ALERT",
    "CONNECTION_ATTEMPT",
    "LOGON_ATTEMPT",
}

# Well-known empty or null cryptographic hashes
EMPTY_NULL_HASHES: Set[str] = {
    "d41d8cd98f00b204e9800998ecf8427e",  # MD5 of empty string
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA1 of empty string
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA256 of empty string
    "0" * 32,
    "0" * 40,
    "0" * 64,
}


class EntityNormalizer:
    """
    Normalizes security entities, validates data formats, and classifies
    common or generic entities to prevent false-positive correlations.
    """

    @staticmethod
    def normalize_ip(ip_str: Optional[str]) -> Tuple[Optional[str], bool, bool]:
        """
        Validates and canonicalizes an IPv4 or IPv6 address.
        Returns: (normalized_ip, is_valid, is_private)
        """
        if not ip_str or not isinstance(ip_str, str):
            return None, False, False

        cleaned = ip_str.strip()
        if not cleaned:
            return None, False, False

        try:
            ip_obj = ipaddress.ip_address(cleaned)
            normalized = str(ip_obj)
            is_private = ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
            return normalized, True, is_private
        except ValueError:
            return None, False, False

    @staticmethod
    def is_public_resolver_or_infrastructure(ip_str: str) -> bool:
        """Determines if an IP address is a public resolver or shared infrastructure."""
        norm_ip, is_valid, is_private = EntityNormalizer.normalize_ip(ip_str)
        if not is_valid or not norm_ip:
            return False
        return norm_ip in PUBLIC_RESOLVERS_AND_CDNS

    @staticmethod
    def normalize_hostname(hostname: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """
        Normalizes hostname string.
        Returns: (normalized_full_hostname, short_hostname)
        """
        if not hostname or not isinstance(hostname, str):
            return None, None

        cleaned = hostname.strip().lower()
        if not cleaned:
            return None, None

        # Extract short hostname (before first dot)
        short_name = cleaned.split(".")[0] if "." in cleaned else cleaned
        return cleaned, short_name

    @staticmethod
    def normalize_domain(domain: Optional[str]) -> Optional[str]:
        """
        Normalizes a domain or URL to canonical lowercase domain name.
        """
        if not domain or not isinstance(domain, str):
            return None

        cleaned = domain.strip().lower()
        if not cleaned:
            return None

        # Strip URL protocol
        cleaned = re.sub(r"^https?://", "", cleaned)
        # Strip trailing slashes and URI paths first
        cleaned = cleaned.split("/")[0].strip(".")
        # Strip port number
        cleaned = re.sub(r":\d+$", "", cleaned)
        if not cleaned:
            return None

        return cleaned

    @staticmethod
    def is_common_domain(domain: str) -> bool:
        """Checks whether the domain is a common public or CDN infrastructure domain."""
        norm = EntityNormalizer.normalize_domain(domain)
        if not norm:
            return False

        # Exact match or subdomain of common domains
        for common in COMMON_EXTERNAL_DOMAINS:
            if norm == common or norm.endswith("." + common):
                return True
        return False

    @staticmethod
    def normalize_hash(hash_val: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """
        Validates and normalizes cryptographic hashes.
        Returns: (normalized_hash, hash_algorithm)
        """
        if not hash_val or not isinstance(hash_val, str):
            return None, None

        cleaned = hash_val.strip().lower()
        if not cleaned or cleaned in EMPTY_NULL_HASHES:
            return None, None

        # Verify purely hexadecimal
        if not re.fullmatch(r"^[0-9a-f]+$", cleaned):
            return None, None

        length = len(cleaned)
        if length == 32:
            return cleaned, "MD5"
        elif length == 40:
            return cleaned, "SHA1"
        elif length == 64:
            return cleaned, "SHA256"
        return None, None

    @staticmethod
    def normalize_username(username: Optional[str]) -> Tuple[Optional[str], bool]:
        """
        Normalizes username by stripping domain prefixes and lowercase conversion.
        Returns: (normalized_username, is_generic)
        """
        if not username or not isinstance(username, str):
            return None, False

        cleaned = username.strip().lower()
        if not cleaned:
            return None, False

        # Strip domain backslash (e.g., 'CORP\jdoe' -> 'jdoe')
        if "\\" in cleaned:
            cleaned = cleaned.split("\\")[-1]

        # Strip email domain suffix (e.g., 'jdoe@corp.internal' -> 'jdoe')
        if "@" in cleaned:
            cleaned = cleaned.split("@")[0]

        cleaned = cleaned.strip()
        if not cleaned:
            return None, False

        is_generic = cleaned in GENERIC_USERNAMES
        return cleaned, is_generic

    @staticmethod
    def normalize_process(process_path_or_name: Optional[str]) -> Tuple[Optional[str], Optional[str], bool]:
        """
        Normalizes process name and path.
        Returns: (normalized_executable_name, normalized_full_path, is_generic)
        """
        if not process_path_or_name or not isinstance(process_path_or_name, str):
            return None, None, False

        cleaned = process_path_or_name.strip()
        if not cleaned:
            return None, None, False

        # Normalize slashes
        norm_path = cleaned.replace("\\", "/").lower()
        exe_name = norm_path.split("/")[-1]
        is_generic = exe_name in GENERIC_PROCESS_NAMES
        return exe_name, norm_path, is_generic
