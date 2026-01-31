"""
Indicator of Compromise (IOC) types and handling for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# IOC TYPES
# ══════════════════════════════════════════════════════════════════════════════

"""
    IOCType

Enumeration of supported IOC types.
"""
@enum IOCType begin
    IOC_IP
    IOC_DOMAIN
    IOC_URL
    IOC_HASH_MD5
    IOC_HASH_SHA1
    IOC_HASH_SHA256
    IOC_EMAIL
    IOC_FILE_PATH
    IOC_REGISTRY_KEY
    IOC_MUTEX
    IOC_USER_AGENT
    IOC_JA3
    IOC_CVE
    IOC_YARA_RULE
    IOC_CIDR
    IOC_ASN
    IOC_BITCOIN_ADDRESS
    IOC_IMPHASH
    IOC_SSDEEP
end

"""
    IOCCategory

High-level IOC categories.
"""
@enum IOCCategory begin
    CATEGORY_NETWORK
    CATEGORY_FILE
    CATEGORY_IDENTITY
    CATEGORY_SYSTEM
    CATEGORY_BEHAVIORAL
end

"""
Get category for IOC type.
"""
function get_ioc_category(ioc_type::IOCType)::IOCCategory
    network_types = [IOC_IP, IOC_DOMAIN, IOC_URL, IOC_CIDR, IOC_ASN, IOC_JA3]
    file_types = [IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256, IOC_FILE_PATH, IOC_IMPHASH, IOC_SSDEEP]
    identity_types = [IOC_EMAIL, IOC_BITCOIN_ADDRESS]
    system_types = [IOC_REGISTRY_KEY, IOC_MUTEX]
    
    if ioc_type in network_types
        return CATEGORY_NETWORK
    elseif ioc_type in file_types
        return CATEGORY_FILE
    elseif ioc_type in identity_types
        return CATEGORY_IDENTITY
    elseif ioc_type in system_types
        return CATEGORY_SYSTEM
    else
        return CATEGORY_BEHAVIORAL
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# IOC STRUCTURE
# ══════════════════════════════════════════════════════════════════════════════

"""
    IOC

Indicator of Compromise with metadata.
"""
struct IOC
    id::UUID
    ioc_type::IOCType
    value::String
    normalized_value::String
    
    # Temporal data
    first_seen::DateTime
    last_seen::DateTime
    created_at::DateTime
    
    # Source information
    source::String
    source_ref::String
    confidence::Float64  # 0.0 - 1.0
    
    # Context
    tags::Vector{String}
    context::Dict{String, Any}
    
    # Relationships
    related_iocs::Vector{UUID}
    threat_actors::Vector{String}
    campaigns::Vector{String}
    
    # Scoring
    severity::Float64  # 0.0 - 10.0
    risk_score::Float64  # 0.0 - 100.0
end

"""
Create new IOC.
"""
function create_ioc(ioc_type::IOCType, value::String;
                   source::String="manual",
                   source_ref::String="",
                   confidence::Float64=0.5,
                   tags::Vector{String}=String[],
                   context::Dict{String, Any}=Dict{String, Any}())::IOC
    
    # Validate IOC
    if !validate_ioc(ioc_type, value)
        throw(ArgumentError("Invalid IOC value for type $ioc_type: $value"))
    end
    
    # Normalize value
    normalized = normalize_ioc(ioc_type, value)
    
    now_time = now()
    
    return IOC(
        uuid4(),
        ioc_type,
        value,
        normalized,
        now_time,
        now_time,
        now_time,
        source,
        source_ref,
        confidence,
        tags,
        context,
        UUID[],
        String[],
        String[],
        0.0,
        0.0
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# IOC VALIDATION
# ══════════════════════════════════════════════════════════════════════════════

"""
Validate IOC value against type-specific rules.
"""
function validate_ioc(ioc_type::IOCType, value::String)::Bool
    value = strip(value)
    
    return if ioc_type == IOC_IP
        validate_ip(value)
    elseif ioc_type == IOC_DOMAIN
        validate_domain(value)
    elseif ioc_type == IOC_URL
        validate_url(value)
    elseif ioc_type == IOC_HASH_MD5
        validate_md5(value)
    elseif ioc_type == IOC_HASH_SHA1
        validate_sha1(value)
    elseif ioc_type == IOC_HASH_SHA256
        validate_sha256(value)
    elseif ioc_type == IOC_EMAIL
        validate_email(value)
    elseif ioc_type == IOC_CVE
        validate_cve(value)
    elseif ioc_type == IOC_CIDR
        validate_cidr(value)
    elseif ioc_type == IOC_JA3
        validate_ja3(value)
    elseif ioc_type == IOC_BITCOIN_ADDRESS
        validate_bitcoin(value)
    else
        !isempty(value)  # Basic validation for other types
    end
end

"""
Validate IPv4 address.
"""
function validate_ip(value::String)::Bool
    # IPv4
    ipv4_pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    
    # IPv6 (simplified)
    ipv6_pattern = r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$"
    
    return occursin(ipv4_pattern, value) || occursin(ipv6_pattern, value)
end

"""
Validate domain name.
"""
function validate_domain(value::String)::Bool
    domain_pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    return occursin(domain_pattern, value)
end

"""
Validate URL.
"""
function validate_url(value::String)::Bool
    url_pattern = r"^https?://[^\s/$.?#].[^\s]*$"i
    return occursin(url_pattern, value)
end

"""
Validate MD5 hash.
"""
function validate_md5(value::String)::Bool
    return occursin(r"^[a-fA-F0-9]{32}$", value)
end

"""
Validate SHA1 hash.
"""
function validate_sha1(value::String)::Bool
    return occursin(r"^[a-fA-F0-9]{40}$", value)
end

"""
Validate SHA256 hash.
"""
function validate_sha256(value::String)::Bool
    return occursin(r"^[a-fA-F0-9]{64}$", value)
end

"""
Validate email address.
"""
function validate_email(value::String)::Bool
    email_pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    return occursin(email_pattern, value)
end

"""
Validate CVE identifier.
"""
function validate_cve(value::String)::Bool
    cve_pattern = r"^CVE-\d{4}-\d{4,}$"i
    return occursin(cve_pattern, value)
end

"""
Validate CIDR notation.
"""
function validate_cidr(value::String)::Bool
    cidr_pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/(?:[0-9]|[1-2][0-9]|3[0-2])$"
    return occursin(cidr_pattern, value)
end

"""
Validate JA3 fingerprint.
"""
function validate_ja3(value::String)::Bool
    return occursin(r"^[a-fA-F0-9]{32}$", value)
end

"""
Validate Bitcoin address.
"""
function validate_bitcoin(value::String)::Bool
    # P2PKH, P2SH, or Bech32
    return occursin(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$", value) ||
           occursin(r"^bc1[a-zA-HJ-NP-Z0-9]{25,90}$", value)
end

# ══════════════════════════════════════════════════════════════════════════════
# IOC NORMALIZATION
# ══════════════════════════════════════════════════════════════════════════════

"""
Normalize IOC value for consistent comparison.
"""
function normalize_ioc(ioc_type::IOCType, value::String)::String
    value = strip(value)
    
    return if ioc_type == IOC_IP
        normalize_ip(value)
    elseif ioc_type == IOC_DOMAIN
        normalize_domain(value)
    elseif ioc_type == IOC_URL
        normalize_url(value)
    elseif ioc_type in [IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256, IOC_JA3, IOC_IMPHASH]
        lowercase(value)
    elseif ioc_type == IOC_EMAIL
        lowercase(value)
    elseif ioc_type == IOC_CVE
        uppercase(value)
    else
        value
    end
end

"""
Normalize IP address.
"""
function normalize_ip(value::String)::String
    # For IPv4, remove leading zeros
    if occursin(".", value)
        parts = split(value, ".")
        return join([string(parse(Int, p)) for p in parts], ".")
    end
    # IPv6 - lowercase
    return lowercase(value)
end

"""
Normalize domain name.
"""
function normalize_domain(value::String)::String
    # Lowercase, remove trailing dot
    normalized = lowercase(value)
    return rstrip(normalized, '.')
end

"""
Normalize URL.
"""
function normalize_url(value::String)::String
    # Lowercase scheme and host
    # This is simplified - full URL normalization is complex
    if startswith(lowercase(value), "http://")
        return "http://" * value[8:end]
    elseif startswith(lowercase(value), "https://")
        return "https://" * value[9:end]
    end
    return value
end

# ══════════════════════════════════════════════════════════════════════════════
# IOC OPERATIONS
# ══════════════════════════════════════════════════════════════════════════════

"""
Detect IOC type from value.
"""
function detect_ioc_type(value::String)::Union{IOCType, Nothing}
    value = strip(value)
    
    # Try each type
    if validate_md5(value) return IOC_HASH_MD5 end
    if validate_sha1(value) return IOC_HASH_SHA1 end
    if validate_sha256(value) return IOC_HASH_SHA256 end
    if validate_ip(value) return IOC_IP end
    if validate_cidr(value) return IOC_CIDR end
    if validate_cve(value) return IOC_CVE end
    if validate_email(value) return IOC_EMAIL end
    if validate_bitcoin(value) return IOC_BITCOIN_ADDRESS end
    if validate_url(value) return IOC_URL end
    if validate_domain(value) return IOC_DOMAIN end
    
    return nothing
end

"""
Parse IOC with automatic type detection.
"""
function parse_ioc(value::String; source::String="auto-detect")::Union{IOC, Nothing}
    detected_type = detect_ioc_type(value)
    
    if isnothing(detected_type)
        return nothing
    end
    
    return create_ioc(detected_type, value; source=source)
end

"""
Extract all IOCs from text.
"""
function extract_iocs(text::String)::Vector{IOC}
    iocs = IOC[]
    
    # IP addresses
    for m in eachmatch(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b", text)
        ioc = parse_ioc(m.match)
        !isnothing(ioc) && push!(iocs, ioc)
    end
    
    # Domains
    for m in eachmatch(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b", text)
        if !validate_ip(m.match)  # Avoid IP-like matches
            ioc = parse_ioc(m.match)
            !isnothing(ioc) && push!(iocs, ioc)
        end
    end
    
    # Hashes (MD5, SHA1, SHA256)
    for m in eachmatch(r"\b[a-fA-F0-9]{32,64}\b", text)
        ioc = parse_ioc(m.match)
        !isnothing(ioc) && push!(iocs, ioc)
    end
    
    # URLs
    for m in eachmatch(r"https?://[^\s<>\"']+", text)
        ioc = parse_ioc(m.match)
        !isnothing(ioc) && push!(iocs, ioc)
    end
    
    # CVEs
    for m in eachmatch(r"\bCVE-\d{4}-\d{4,}\b"i, text)
        ioc = parse_ioc(m.match)
        !isnothing(ioc) && push!(iocs, ioc)
    end
    
    # Emails
    for m in eachmatch(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", text)
        ioc = parse_ioc(m.match)
        !isnothing(ioc) && push!(iocs, ioc)
    end
    
    return iocs
end

"""
Check if IOC is whitelisted.
"""
function is_whitelisted(ioc::IOC, whitelist::Vector{String})::Bool
    return ioc.normalized_value in whitelist
end

"""
Defang IOC for safe display.
"""
function defang_ioc(ioc::IOC)::String
    value = ioc.value
    
    if ioc.ioc_type == IOC_IP
        return replace(value, "." => "[.]")
    elseif ioc.ioc_type == IOC_DOMAIN
        return replace(value, "." => "[.]")
    elseif ioc.ioc_type == IOC_URL
        value = replace(value, "http://" => "hxxp://")
        value = replace(value, "https://" => "hxxps://")
        return replace(value, "." => "[.]")
    elseif ioc.ioc_type == IOC_EMAIL
        return replace(value, "@" => "[@]")
    else
        return value
    end
end

"""
Refang IOC from safe display format.
"""
function refang_ioc(value::String)::String
    value = replace(value, "[.]" => ".")
    value = replace(value, "hxxp://" => "http://")
    value = replace(value, "hxxps://" => "https://")
    value = replace(value, "[@]" => "@")
    return value
end
