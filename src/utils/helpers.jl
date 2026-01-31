"""
Utility functions for Vortex.
"""

using Printf

# ══════════════════════════════════════════════════════════════════════════════
# STRING UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Escape special regex characters.
"""
function escape_string(s::String)::String
    special = raw"\.^$*+?{}[]|()"
    result = ""
    for c in s
        if c in special
            result *= "\\" * c
        else
            result *= c
        end
    end
    return result
end

"""
Truncate string to max length.
"""
function truncate_string(s::String, max_length::Int; suffix::String="...")::String
    if length(s) <= max_length
        return s
    end
    return s[1:max_length - length(suffix)] * suffix
end

"""
Clean and normalize string.
"""
function clean_string(s::String)::String
    # Remove leading/trailing whitespace
    s = strip(s)
    # Remove non-printable characters
    s = replace(s, r"[^\x20-\x7E]" => "")
    return s
end

# ══════════════════════════════════════════════════════════════════════════════
# NETWORK UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Check if IP is in private range.
"""
function is_private_ip(ip::String)::Bool
    # Parse IP octets
    parts = split(ip, ".")
    length(parts) != 4 && return false
    
    try
        octets = parse.(Int, parts)
        
        # 10.0.0.0/8
        if octets[1] == 10
            return true
        end
        
        # 172.16.0.0/12
        if octets[1] == 172 && octets[2] >= 16 && octets[2] <= 31
            return true
        end
        
        # 192.168.0.0/16
        if octets[1] == 192 && octets[2] == 168
            return true
        end
        
        # 127.0.0.0/8 (loopback)
        if octets[1] == 127
            return true
        end
        
        return false
    catch
        return false
    end
end

"""
Check if IP is in CIDR range.
"""
function ip_in_cidr(ip::String, cidr::String)::Bool
    try
        # Parse CIDR
        parts = split(cidr, "/")
        network = parts[1]
        prefix = parse(Int, parts[2])
        
        # Convert IPs to integers
        ip_int = ip_to_int(ip)
        network_int = ip_to_int(network)
        
        # Create mask
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        
        return (ip_int & mask) == (network_int & mask)
    catch
        return false
    end
end

"""
Convert IP to integer.
"""
function ip_to_int(ip::String)::UInt32
    parts = split(ip, ".")
    octets = parse.(UInt32, parts)
    return (octets[1] << 24) | (octets[2] << 16) | (octets[3] << 8) | octets[4]
end

"""
Convert integer to IP.
"""
function int_to_ip(n::UInt32)::String
    return string(
        (n >> 24) & 0xFF, ".",
        (n >> 16) & 0xFF, ".",
        (n >> 8) & 0xFF, ".",
        n & 0xFF
    )
end

"""
Extract domain from URL.
"""
function extract_domain(url::String)::Union{String, Nothing}
    m = match(r"https?://([^/:]+)", url)
    return m !== nothing ? m.captures[1] : nothing
end

"""
Get TLD from domain.
"""
function get_tld(domain::String)::String
    parts = split(domain, ".")
    if length(parts) >= 2
        return parts[end]
    end
    return domain
end

"""
Get registered domain (base + TLD).
"""
function get_registered_domain(domain::String)::String
    parts = split(domain, ".")
    if length(parts) >= 2
        return join(parts[end-1:end], ".")
    end
    return domain
end

# ══════════════════════════════════════════════════════════════════════════════
# HASH UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Detect hash type.
"""
function detect_hash_type(hash::String)::Union{IOCType, Nothing}
    hash = lowercase(strip(hash))
    
    if !occursin(r"^[a-f0-9]+$", hash)
        return nothing
    end
    
    len = length(hash)
    
    if len == 32
        return IOC_HASH_MD5
    elseif len == 40
        return IOC_HASH_SHA1
    elseif len == 64
        return IOC_HASH_SHA256
    else
        return nothing
    end
end

"""
Normalize hash to lowercase.
"""
function normalize_hash(hash::String)::String
    return lowercase(strip(hash))
end

# ══════════════════════════════════════════════════════════════════════════════
# TIME UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Format duration in human-readable form.
"""
function format_duration(seconds::Int)::String
    if seconds < 60
        return "$(seconds)s"
    elseif seconds < 3600
        mins = seconds ÷ 60
        secs = seconds % 60
        return "$(mins)m $(secs)s"
    elseif seconds < 86400
        hours = seconds ÷ 3600
        mins = (seconds % 3600) ÷ 60
        return "$(hours)h $(mins)m"
    else
        days = seconds ÷ 86400
        hours = (seconds % 86400) ÷ 3600
        return "$(days)d $(hours)h"
    end
end

"""
Get age of datetime in human-readable form.
"""
function time_ago(dt::DateTime)::String
    diff = now() - dt
    seconds = Dates.value(diff) ÷ 1000
    
    if seconds < 0
        return "in the future"
    elseif seconds < 60
        return "just now"
    elseif seconds < 3600
        mins = seconds ÷ 60
        return "$(mins) minute$(mins > 1 ? "s" : "") ago"
    elseif seconds < 86400
        hours = seconds ÷ 3600
        return "$(hours) hour$(hours > 1 ? "s" : "") ago"
    elseif seconds < 604800
        days = seconds ÷ 86400
        return "$(days) day$(days > 1 ? "s" : "") ago"
    else
        weeks = seconds ÷ 604800
        return "$(weeks) week$(weeks > 1 ? "s" : "") ago"
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# FORMATTING UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Format number with thousands separator.
"""
function format_number(n::Number)::String
    str = string(round(Int, n))
    parts = String[]
    
    while length(str) > 3
        pushfirst!(parts, str[end-2:end])
        str = str[1:end-3]
    end
    pushfirst!(parts, str)
    
    return join(parts, ",")
end

"""
Format bytes in human-readable form.
"""
function format_bytes(bytes::Int)::String
    if bytes < 1024
        return "$(bytes) B"
    elseif bytes < 1024^2
        return @sprintf("%.1f KB", bytes / 1024)
    elseif bytes < 1024^3
        return @sprintf("%.1f MB", bytes / 1024^2)
    else
        return @sprintf("%.1f GB", bytes / 1024^3)
    end
end

"""
Format percentage.
"""
function format_percent(value::Float64; decimals::Int=1)::String
    return @sprintf("%.*f%%", decimals, value * 100)
end

# ══════════════════════════════════════════════════════════════════════════════
# COLLECTION UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Group items by key function.
"""
function group_by(items::Vector{T}, key_fn::Function)::Dict where T
    result = Dict{Any, Vector{T}}()
    for item in items
        k = key_fn(item)
        if !haskey(result, k)
            result[k] = T[]
        end
        push!(result[k], item)
    end
    return result
end

"""
Count items by key function.
"""
function count_by(items::Vector{T}, key_fn::Function)::Dict where T
    result = Dict{Any, Int}()
    for item in items
        k = key_fn(item)
        result[k] = get(result, k, 0) + 1
    end
    return result
end

"""
Get top N items by value.
"""
function top_n(dict::Dict{K, V}, n::Int; rev::Bool=true) where {K, V<:Number}
    pairs = collect(dict)
    sort!(pairs, by=x -> x[2], rev=rev)
    return pairs[1:min(n, length(pairs))]
end

# ══════════════════════════════════════════════════════════════════════════════
# RANDOM UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Generate random hex string.
"""
function random_hex(length::Int)::String
    chars = "0123456789abcdef"
    return String([rand(chars) for _ in 1:length])
end

"""
Shuffle vector (Fisher-Yates).
"""
function shuffle(v::Vector{T}) where T
    result = copy(v)
    n = length(result)
    for i in n:-1:2
        j = rand(1:i)
        result[i], result[j] = result[j], result[i]
    end
    return result
end

# ══════════════════════════════════════════════════════════════════════════════
# VALIDATION UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

"""
Validate required fields.
"""
function validate_required(data::Dict, fields::Vector{Symbol})::Vector{String}
    errors = String[]
    for field in fields
        if !haskey(data, field) || data[field] === nothing || isempty(string(data[field]))
            push!(errors, "Missing required field: $field")
        end
    end
    return errors
end

"""
Validate field type.
"""
function validate_type(value, expected_type::Type; field_name::String="value")::Union{String, Nothing}
    if !(value isa expected_type)
        return "$field_name must be $(expected_type), got $(typeof(value))"
    end
    return nothing
end

"""
Validate string length.
"""
function validate_length(value::String, min_len::Int, max_len::Int; 
                        field_name::String="value")::Union{String, Nothing}
    len = length(value)
    if len < min_len
        return "$field_name must be at least $min_len characters"
    elseif len > max_len
        return "$field_name must be at most $max_len characters"
    end
    return nothing
end

"""
Parse category string to enum.
"""
function parse_category(tag::String)::ThreatCategory
    tag_lower = lowercase(tag)
    
    if contains(tag_lower, "malware")
        return THREAT_MALWARE
    elseif contains(tag_lower, "botnet")
        return THREAT_BOTNET
    elseif contains(tag_lower, "c2") || contains(tag_lower, "command")
        return THREAT_C2
    elseif contains(tag_lower, "phishing")
        return THREAT_PHISHING
    elseif contains(tag_lower, "ransomware")
        return THREAT_RANSOMWARE
    elseif contains(tag_lower, "exploit")
        return THREAT_EXPLOIT
    elseif contains(tag_lower, "apt")
        return THREAT_APT
    elseif contains(tag_lower, "scan")
        return THREAT_SCANNER
    elseif contains(tag_lower, "spam")
        return THREAT_SPAM
    elseif contains(tag_lower, "miner") || contains(tag_lower, "crypto")
        return THREAT_CRYPTOMINER
    else
        return THREAT_UNKNOWN
    end
end
