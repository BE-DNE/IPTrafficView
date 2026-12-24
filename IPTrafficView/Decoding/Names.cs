namespace IPTrafficView.Decoding;

/// <summary>IANA names for protocol numbers, TLS cipher suites, IKE transforms, ...</summary>
internal static class Names
{
    // ---- IP ---------------------------------------------------------------------------------

    public static string IpProtocol(byte p) => p switch
    {
        0 => "HOPOPT",
        1 => "ICMP",
        2 => "IGMP",
        4 => "IP-in-IP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6-in-IPv4",
        43 => "IPv6-Route",
        44 => "IPv6-Frag",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        59 => "IPv6-NoNxt",
        60 => "IPv6-Opts",
        89 => "OSPF",
        103 => "PIM",
        112 => "VRRP",
        115 => "L2TPv3",
        132 => "SCTP",
        _ => $"IP-{p}"
    };

    public static string Dscp(int dscp) => dscp switch
    {
        0 => "CS0 (best effort)",
        8 => "CS1 (low priority)",
        10 => "AF11", 12 => "AF12", 14 => "AF13",
        16 => "CS2", 18 => "AF21", 20 => "AF22", 22 => "AF23",
        24 => "CS3", 26 => "AF31", 28 => "AF32", 30 => "AF33",
        32 => "CS4", 34 => "AF41", 36 => "AF42", 38 => "AF43",
        40 => "CS5", 44 => "VOICE-ADMIT", 46 => "EF (expedited)",
        48 => "CS6 (network control)", 56 => "CS7",
        _ => dscp.ToString()
    };

    public static string Ecn(int ecn) => ecn switch
    {
        0 => "Not-ECT",
        1 => "ECT(1)",
        2 => "ECT(0)",
        _ => "CE (congestion experienced)"
    };

    public static string IcmpType(byte type, byte code) => type switch
    {
        0 => "Echo reply",
        3 => "Destination unreachable: " + code switch
        {
            0 => "network unreachable",
            1 => "host unreachable",
            2 => "protocol unreachable",
            3 => "port unreachable",
            4 => "fragmentation needed (DF set)",
            9 or 10 or 13 => "administratively prohibited",
            _ => $"code {code}"
        },
        4 => "Source quench",
        5 => "Redirect",
        8 => "Echo request",
        9 => "Router advertisement",
        10 => "Router solicitation",
        11 => code == 0 ? "Time exceeded (TTL)" : "Time exceeded (reassembly)",
        12 => "Parameter problem",
        13 => "Timestamp",
        14 => "Timestamp reply",
        _ => $"Type {type}"
    };

    /// <summary>Well-known service for a port, used to label conversations.</summary>
    public static string? Service(int port) => port switch
    {
        20 or 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 or 587 => "SMTP",
        53 => "DNS",
        67 or 68 => "DHCP",
        80 or 8080 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        123 => "NTP",
        135 => "MS-RPC",
        137 or 138 or 139 => "NetBIOS",
        143 => "IMAP",
        161 or 162 => "SNMP",
        389 => "LDAP",
        443 or 8443 => "HTTPS",
        445 => "SMB",
        465 => "SMTPS",
        500 => "IKE (ISAKMP)",
        514 => "Syslog",
        636 => "LDAPS",
        853 => "DNS-over-TLS",
        993 => "IMAPS",
        995 => "POP3S",
        1194 => "OpenVPN",
        1433 => "MS-SQL",
        1701 => "L2TP",
        1723 => "PPTP",
        1900 => "SSDP",
        3389 => "RDP",
        3478 => "STUN",
        4500 => "IPsec NAT-T",
        5353 => "mDNS",
        5355 => "LLMNR",
        5985 => "WinRM (HTTP)",
        5986 => "WinRM (HTTPS)",
        51820 => "WireGuard",
        _ => null
    };

    // ---- TLS --------------------------------------------------------------------------------

    public static string TlsVersion(ushort v) => v switch
    {
        0x0200 => "SSL 2.0",
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        0xFEFF => "DTLS 1.0",
        0xFEFD => "DTLS 1.2",
        0xFEFC => "DTLS 1.3",
        _ when IsGrease(v) => "GREASE",
        _ when (v >> 8) == 0x7F => $"TLS 1.3 draft {v & 0xFF}",
        _ => $"0x{v:X4}"
    };

    public static bool IsGrease(ushort v) => (v & 0x0F0F) == 0x0A0A && (v >> 8) == (v & 0xFF);

    public static string TlsContentType(byte t) => t switch
    {
        20 => "Change Cipher Spec",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application Data",
        24 => "Heartbeat",
        25 => "TLS12 CID",
        _ => $"Unknown ({t})"
    };

    public static string TlsHandshakeType(byte t) => t switch
    {
        0 => "Hello Request",
        1 => "Client Hello",
        2 => "Server Hello",
        3 => "Hello Verify Request",
        4 => "New Session Ticket",
        5 => "End Of Early Data",
        8 => "Encrypted Extensions",
        11 => "Certificate",
        12 => "Server Key Exchange",
        13 => "Certificate Request",
        14 => "Server Hello Done",
        15 => "Certificate Verify",
        16 => "Client Key Exchange",
        20 => "Finished",
        24 => "Key Update",
        254 => "Message Hash",
        _ => $"Handshake type {t}"
    };

    public static string TlsAlert(byte level, byte desc) =>
        (level == 2 ? "Fatal: " : level == 1 ? "Warning: " : "") + desc switch
        {
            0 => "close_notify",
            10 => "unexpected_message",
            20 => "bad_record_mac",
            22 => "record_overflow",
            40 => "handshake_failure",
            42 => "bad_certificate",
            43 => "unsupported_certificate",
            44 => "certificate_revoked",
            45 => "certificate_expired",
            46 => "certificate_unknown",
            47 => "illegal_parameter",
            48 => "unknown_ca",
            49 => "access_denied",
            50 => "decode_error",
            51 => "decrypt_error",
            70 => "protocol_version",
            71 => "insufficient_security",
            80 => "internal_error",
            86 => "inappropriate_fallback",
            90 => "user_canceled",
            100 => "no_renegotiation",
            109 => "missing_extension",
            110 => "unsupported_extension",
            112 => "unrecognized_name",
            113 => "bad_certificate_status_response",
            115 => "unknown_psk_identity",
            116 => "certificate_required",
            120 => "no_application_protocol",
            121 => "ech_required",
            _ => $"alert {desc}"
        };

    private static readonly Dictionary<ushort, string> CipherSuites = new()
    {
        [0x0000] = "TLS_NULL_WITH_NULL_NULL",
        [0x0001] = "TLS_RSA_WITH_NULL_MD5",
        [0x0002] = "TLS_RSA_WITH_NULL_SHA",
        [0x0004] = "TLS_RSA_WITH_RC4_128_MD5",
        [0x0005] = "TLS_RSA_WITH_RC4_128_SHA",
        [0x000A] = "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        [0x0016] = "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        [0x002F] = "TLS_RSA_WITH_AES_128_CBC_SHA",
        [0x0032] = "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
        [0x0033] = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        [0x0035] = "TLS_RSA_WITH_AES_256_CBC_SHA",
        [0x0038] = "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
        [0x0039] = "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        [0x003B] = "TLS_RSA_WITH_NULL_SHA256",
        [0x003C] = "TLS_RSA_WITH_AES_128_CBC_SHA256",
        [0x003D] = "TLS_RSA_WITH_AES_256_CBC_SHA256",
        [0x0041] = "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
        [0x0067] = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        [0x006B] = "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        [0x0084] = "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        [0x008C] = "TLS_PSK_WITH_AES_128_CBC_SHA",
        [0x008D] = "TLS_PSK_WITH_AES_256_CBC_SHA",
        [0x009C] = "TLS_RSA_WITH_AES_128_GCM_SHA256",
        [0x009D] = "TLS_RSA_WITH_AES_256_GCM_SHA384",
        [0x009E] = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        [0x009F] = "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        [0x00A2] = "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
        [0x00A3] = "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
        [0x00A8] = "TLS_PSK_WITH_AES_128_GCM_SHA256",
        [0x00A9] = "TLS_PSK_WITH_AES_256_GCM_SHA384",
        [0x00FF] = "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        [0x1301] = "TLS_AES_128_GCM_SHA256",
        [0x1302] = "TLS_AES_256_GCM_SHA384",
        [0x1303] = "TLS_CHACHA20_POLY1305_SHA256",
        [0x1304] = "TLS_AES_128_CCM_SHA256",
        [0x1305] = "TLS_AES_128_CCM_8_SHA256",
        [0x5600] = "TLS_FALLBACK_SCSV",
        [0xC006] = "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
        [0xC007] = "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        [0xC008] = "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        [0xC009] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        [0xC00A] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        [0xC010] = "TLS_ECDHE_RSA_WITH_NULL_SHA",
        [0xC011] = "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        [0xC012] = "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        [0xC013] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        [0xC014] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        [0xC023] = "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        [0xC024] = "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        [0xC027] = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        [0xC028] = "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        [0xC02B] = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        [0xC02C] = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        [0xC02F] = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        [0xC030] = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        [0xC035] = "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
        [0xC036] = "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
        [0xC072] = "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
        [0xC09C] = "TLS_RSA_WITH_AES_128_CCM",
        [0xC09D] = "TLS_RSA_WITH_AES_256_CCM",
        [0xC0A8] = "TLS_PSK_WITH_AES_128_CCM_8",
        [0xC0AC] = "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        [0xC0AD] = "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        [0xC0AE] = "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        [0xC0AF] = "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
        [0xCCA8] = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xCCA9] = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xCCAA] = "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        [0xCCAB] = "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
        [0xCCAC] = "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        [0xD001] = "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256",
    };

    public static string CipherSuite(ushort id) =>
        CipherSuites.TryGetValue(id, out var n) ? n : IsGrease(id) ? "GREASE (reserved)" : $"Unknown cipher suite 0x{id:X4}";

    /// <summary>
    /// The bulk encryption algorithm of a TLS cipher suite, e.g. "AES-256-GCM", "ChaCha20-Poly1305",
    /// with a warning for broken/no encryption.
    /// </summary>
    public static string CipherAlgorithm(ushort id)
    {
        if (!CipherSuites.TryGetValue(id, out var name)) return "unknown";
        string bulk = name.Contains("_WITH_") ? name[(name.IndexOf("_WITH_", StringComparison.Ordinal) + 6)..] : name[4..];
        string result;
        if (bulk.StartsWith("AES_128_GCM")) result = "AES-128-GCM";
        else if (bulk.StartsWith("AES_256_GCM")) result = "AES-256-GCM";
        else if (bulk.StartsWith("AES_128_CCM_8")) result = "AES-128-CCM-8";
        else if (bulk.StartsWith("AES_256_CCM_8")) result = "AES-256-CCM-8";
        else if (bulk.StartsWith("AES_128_CCM")) result = "AES-128-CCM";
        else if (bulk.StartsWith("AES_256_CCM")) result = "AES-256-CCM";
        else if (bulk.StartsWith("AES_128_CBC")) result = "AES-128-CBC";
        else if (bulk.StartsWith("AES_256_CBC")) result = "AES-256-CBC";
        else if (bulk.StartsWith("CHACHA20_POLY1305")) result = "ChaCha20-Poly1305";
        else if (bulk.StartsWith("3DES")) result = "3DES-EDE-CBC (weak)";
        else if (bulk.StartsWith("RC4")) result = "RC4-128 (broken)";
        else if (bulk.StartsWith("CAMELLIA_128")) result = "Camellia-128-CBC";
        else if (bulk.StartsWith("CAMELLIA_256")) result = "Camellia-256-CBC";
        else if (bulk.StartsWith("NULL")) result = "NONE – not encrypted!";
        else result = bulk;
        return result;
    }

    public static string KeyExchange(ushort id)
    {
        if (id >> 8 == 0x13) return "(EC)DHE via key_share (TLS 1.3)";
        if (!CipherSuites.TryGetValue(id, out var name) || !name.Contains("_WITH_")) return "";
        var kx = name[4..name.IndexOf("_WITH_", StringComparison.Ordinal)];
        return kx switch
        {
            "RSA" => "RSA key transport (no forward secrecy)",
            "ECDHE_RSA" => "ECDHE, RSA signature",
            "ECDHE_ECDSA" => "ECDHE, ECDSA signature",
            "DHE_RSA" => "DHE, RSA signature",
            _ => kx.Replace('_', ' ')
        };
    }

    public static string TlsExtension(ushort t) => t switch
    {
        0 => "server_name",
        1 => "max_fragment_length",
        5 => "status_request",
        10 => "supported_groups",
        11 => "ec_point_formats",
        13 => "signature_algorithms",
        14 => "use_srtp",
        15 => "heartbeat",
        16 => "application_layer_protocol_negotiation",
        18 => "signed_certificate_timestamp",
        21 => "padding",
        22 => "encrypt_then_mac",
        23 => "extended_master_secret",
        27 => "compress_certificate",
        28 => "record_size_limit",
        34 => "delegated_credentials",
        35 => "session_ticket",
        41 => "pre_shared_key",
        42 => "early_data",
        43 => "supported_versions",
        44 => "cookie",
        45 => "psk_key_exchange_modes",
        47 => "certificate_authorities",
        49 => "post_handshake_auth",
        50 => "signature_algorithms_cert",
        51 => "key_share",
        57 => "quic_transport_parameters",
        0x4469 => "application_settings (old)",
        0x44CD => "application_settings",
        0xFE0D => "encrypted_client_hello",
        0xFF01 => "renegotiation_info",
        _ when IsGrease(t) => "GREASE",
        _ => $"extension {t}"
    };

    public static string NamedGroup(ushort g) => g switch
    {
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x001D => "x25519",
        0x001E => "x448",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11EB => "SecP256r1MLKEM768 (post-quantum hybrid)",
        0x11EC => "X25519MLKEM768 (post-quantum hybrid)",
        0x11ED => "SecP384r1MLKEM1024 (post-quantum hybrid)",
        0x6399 => "X25519Kyber768Draft00 (post-quantum hybrid)",
        _ when IsGrease(g) => "GREASE",
        _ => $"0x{g:X4}"
    };

    public static string SignatureScheme(ushort s) => s switch
    {
        0x0201 => "rsa_pkcs1_sha1",
        0x0203 => "ecdsa_sha1",
        0x0401 => "rsa_pkcs1_sha256",
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0501 => "rsa_pkcs1_sha384",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0601 => "rsa_pkcs1_sha512",
        0x0603 => "ecdsa_secp521r1_sha512",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        0x0806 => "rsa_pss_rsae_sha512",
        0x0807 => "ed25519",
        0x0808 => "ed448",
        0x0809 => "rsa_pss_pss_sha256",
        0x080A => "rsa_pss_pss_sha384",
        0x080B => "rsa_pss_pss_sha512",
        0x0904 => "mldsa44",
        0x0905 => "mldsa65",
        0x0906 => "mldsa87",
        _ when IsGrease(s) => "GREASE",
        _ => $"0x{s:X4}"
    };

    // ---- IKE / IPsec ------------------------------------------------------------------------

    public static string IkeExchange(byte t, int major) => major == 1
        ? t switch
        {
            2 => "Identity Protection (Main Mode)",
            4 => "Aggressive Mode",
            5 => "Informational",
            32 => "Quick Mode",
            _ => $"Exchange {t}"
        }
        : t switch
        {
            34 => "IKE_SA_INIT",
            35 => "IKE_AUTH",
            36 => "CREATE_CHILD_SA",
            37 => "INFORMATIONAL",
            43 => "IKE_INTERMEDIATE",
            _ => $"Exchange {t}"
        };

    public static string IkePayload(byte t) => t switch
    {
        0 => "None",
        1 => "SA (v1)", 2 => "Proposal (v1)", 3 => "Transform (v1)", 4 => "Key Exchange (v1)",
        5 => "Identification (v1)", 6 => "Certificate (v1)", 7 => "Cert Request (v1)", 8 => "Hash (v1)",
        9 => "Signature (v1)", 10 => "Nonce (v1)", 11 => "Notification (v1)", 12 => "Delete (v1)",
        13 => "Vendor ID (v1)", 20 => "NAT-D (v1)", 21 => "NAT-OA (v1)",
        33 => "Security Association",
        34 => "Key Exchange",
        35 => "Identification - Initiator",
        36 => "Identification - Responder",
        37 => "Certificate",
        38 => "Certificate Request",
        39 => "Authentication",
        40 => "Nonce",
        41 => "Notify",
        42 => "Delete",
        43 => "Vendor ID",
        44 => "Traffic Selector - Initiator",
        45 => "Traffic Selector - Responder",
        46 => "Encrypted and Authenticated (SK)",
        47 => "Configuration",
        48 => "EAP",
        53 => "Encrypted Fragment (SKF)",
        _ => $"Payload {t}"
    };

    public static string IkeTransformType(byte t) => t switch
    {
        1 => "Encryption (ENCR)",
        2 => "Pseudo-random function (PRF)",
        3 => "Integrity (INTEG)",
        4 => "Key exchange (DH group)",
        5 => "Extended sequence numbers (ESN)",
        _ => $"Transform type {t}"
    };

    public static string IkeTransform(byte type, ushort id) => type switch
    {
        1 => id switch
        {
            2 => "DES-CBC (broken)",
            3 => "3DES-CBC (weak)",
            11 => "NULL – no encryption!",
            12 => "AES-CBC",
            13 => "AES-CTR",
            14 => "AES-CCM-8",
            15 => "AES-CCM-12",
            16 => "AES-CCM-16",
            18 => "AES-GCM-8",
            19 => "AES-GCM-12",
            20 => "AES-GCM-16",
            21 => "NULL-AUTH-AES-GMAC",
            23 => "Camellia-CBC",
            28 => "ChaCha20-Poly1305",
            _ => $"ENCR {id}"
        },
        2 => id switch
        {
            1 => "PRF HMAC-MD5",
            2 => "PRF HMAC-SHA1",
            4 => "PRF AES128-XCBC",
            5 => "PRF HMAC-SHA2-256",
            6 => "PRF HMAC-SHA2-384",
            7 => "PRF HMAC-SHA2-512",
            8 => "PRF AES128-CMAC",
            _ => $"PRF {id}"
        },
        3 => id switch
        {
            0 => "INTEG NONE (AEAD)",
            1 => "HMAC-MD5-96",
            2 => "HMAC-SHA1-96",
            5 => "AES-XCBC-96",
            12 => "HMAC-SHA2-256-128",
            13 => "HMAC-SHA2-384-192",
            14 => "HMAC-SHA2-512-256",
            _ => $"INTEG {id}"
        },
        4 => id switch
        {
            0 => "none",
            1 => "MODP-768 (group 1, broken)",
            2 => "MODP-1024 (group 2, weak)",
            5 => "MODP-1536 (group 5)",
            14 => "MODP-2048 (group 14)",
            15 => "MODP-3072 (group 15)",
            16 => "MODP-4096 (group 16)",
            19 => "ECP-256 (group 19)",
            20 => "ECP-384 (group 20)",
            21 => "ECP-521 (group 21)",
            24 => "MODP-2048-256 (group 24)",
            31 => "Curve25519 (group 31)",
            32 => "Curve448 (group 32)",
            35 => "ML-KEM-512",
            36 => "ML-KEM-768",
            37 => "ML-KEM-1024",
            _ => $"DH group {id}"
        },
        5 => id == 1 ? "ESN on" : "ESN off",
        _ => id.ToString()
    };

    public static string IkeV1Encryption(int id) => id switch
    {
        1 => "DES-CBC (broken)",
        2 => "IDEA-CBC",
        3 => "Blowfish-CBC",
        5 => "3DES-CBC (weak)",
        6 => "CAST-CBC",
        7 => "AES-CBC",
        8 => "Camellia-CBC",
        _ => $"cipher {id}"
    };

    public static string IkeV1Hash(int id) => id switch
    {
        1 => "MD5", 2 => "SHA1", 3 => "Tiger", 4 => "SHA2-256", 5 => "SHA2-384", 6 => "SHA2-512", _ => $"hash {id}"
    };

    public static string IpsecProtocol(byte id) => id switch
    {
        1 => "IKE", 2 => "AH", 3 => "ESP", _ => $"protocol {id}"
    };

    public static string IkeNotify(ushort t) => t switch
    {
        14 => "NO_PROPOSAL_CHOSEN",
        17 => "INVALID_KE_PAYLOAD",
        24 => "AUTHENTICATION_FAILED",
        16388 => "NAT_DETECTION_SOURCE_IP",
        16389 => "NAT_DETECTION_DESTINATION_IP",
        16390 => "COOKIE",
        16404 => "MULTIPLE_AUTH_SUPPORTED",
        16406 => "EAP_ONLY_AUTHENTICATION",
        16418 => "SIGNATURE_HASH_ALGORITHMS",
        16430 => "IKEV2_FRAGMENTATION_SUPPORTED",
        16431 => "SIGNATURE_HASH_ALGORITHMS",
        16441 => "INTERMEDIATE_EXCHANGE_SUPPORTED",
        _ => t < 16384 ? $"error {t}" : $"status {t}"
    };

    // ---- DNS ---------------------------------------------------------------------------------

    public static string DnsType(ushort t) => t switch
    {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
        28 => "AAAA", 33 => "SRV", 41 => "OPT", 43 => "DS", 46 => "RRSIG", 47 => "NSEC", 48 => "DNSKEY",
        64 => "SVCB", 65 => "HTTPS", 255 => "ANY", 257 => "CAA",
        _ => $"TYPE{t}"
    };

    public static string DnsRcode(int r) => r switch
    {
        0 => "No error", 1 => "Format error", 2 => "Server failure", 3 => "No such name (NXDOMAIN)",
        4 => "Not implemented", 5 => "Refused", _ => $"rcode {r}"
    };

    // ---- SMB --------------------------------------------------------------------------------

    public static string Smb2Command(ushort c) => c switch
    {
        0 => "NEGOTIATE", 1 => "SESSION_SETUP", 2 => "LOGOFF", 3 => "TREE_CONNECT", 4 => "TREE_DISCONNECT",
        5 => "CREATE", 6 => "CLOSE", 7 => "FLUSH", 8 => "READ", 9 => "WRITE", 10 => "LOCK", 11 => "IOCTL",
        12 => "CANCEL", 13 => "ECHO", 14 => "QUERY_DIRECTORY", 15 => "CHANGE_NOTIFY", 16 => "QUERY_INFO",
        17 => "SET_INFO", 18 => "OPLOCK_BREAK",
        _ => $"command {c}"
    };

    public static string Smb2Dialect(ushort d) => d switch
    {
        0x0202 => "SMB 2.0.2", 0x0210 => "SMB 2.1", 0x0300 => "SMB 3.0", 0x0302 => "SMB 3.0.2", 0x0311 => "SMB 3.1.1",
        0x02FF => "SMB 2.???", _ => $"0x{d:X4}"
    };

    public static string Smb3Cipher(ushort c) => c switch
    {
        1 => "AES-128-CCM", 2 => "AES-128-GCM", 3 => "AES-256-CCM", 4 => "AES-256-GCM", _ => $"cipher {c}"
    };
}
