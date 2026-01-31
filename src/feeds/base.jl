"""
Base threat feed structures for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# FEED CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════

"""
    FeedConfig

Configuration for a threat feed.
"""
struct FeedConfig
    # Connection
    url::String
    api_key::Union{String, Nothing}
    headers::Dict{String, String}
    
    # Polling
    poll_interval::Period
    timeout::Int  # seconds
    
    # Parsing
    format::String  # "json", "csv", "stix", "xml"
    parser::Symbol  # Parser function to use
    
    # Filtering
    ioc_types::Vector{IOCType}  # Empty = all types
    min_confidence::Float64
    
    # Rate limiting
    requests_per_minute::Int
    
    # Validation
    verify_ssl::Bool
end

"""
Create default feed config.
"""
function default_feed_config(url::String;
                            api_key::Union{String, Nothing}=nothing,
                            format::String="json")::FeedConfig
    
    headers = Dict{String, String}()
    if !isnothing(api_key)
        headers["Authorization"] = "Bearer $api_key"
    end
    
    return FeedConfig(
        url,
        api_key,
        headers,
        Minute(30),
        60,
        format,
        :default_parser,
        IOCType[],
        0.0,
        60,
        true
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# THREAT FEED
# ══════════════════════════════════════════════════════════════════════════════

"""
    ThreatFeed

Threat intelligence feed.
"""
struct ThreatFeed
    id::UUID
    name::String
    provider::String
    config::FeedConfig
    
    # State
    enabled::Bool
    last_fetch::Union{DateTime, Nothing}
    ioc_count::Int
    
    # Metadata
    tags::Vector{String}
end

"""
Create new threat feed.
"""
function create_feed(name::String, provider::String, config::FeedConfig;
                    tags::Vector{String}=String[])::ThreatFeed
    
    return ThreatFeed(
        uuid4(),
        name,
        provider,
        config,
        true,
        nothing,
        0,
        tags
    )
end

"""
Enable feed.
"""
function enable_feed(feed::ThreatFeed)::ThreatFeed
    return ThreatFeed(
        feed.id,
        feed.name,
        feed.provider,
        feed.config,
        true,
        feed.last_fetch,
        feed.ioc_count,
        feed.tags
    )
end

"""
Disable feed.
"""
function disable_feed(feed::ThreatFeed)::ThreatFeed
    return ThreatFeed(
        feed.id,
        feed.name,
        feed.provider,
        feed.config,
        false,
        feed.last_fetch,
        feed.ioc_count,
        feed.tags
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# FEED FETCHING
# ══════════════════════════════════════════════════════════════════════════════

"""
Fetch intel from feed.
"""
function fetch_intel(feed::ThreatFeed)::Vector{IOC}
    if !feed.enabled
        return IOC[]
    end
    
    config = feed.config
    
    try
        # Make HTTP request
        response = HTTP.get(
            config.url,
            headers=config.headers,
            readtimeout=config.timeout,
            status_exception=false
        )
        
        if response.status != 200
            @warn "Feed request failed" feed=feed.name status=response.status
            return IOC[]
        end
        
        # Parse response
        body = String(response.body)
        
        iocs = if config.format == "json"
            parse_json_feed(body, feed)
        elseif config.format == "csv"
            parse_csv_feed(body, feed)
        elseif config.format == "stix"
            parse_stix_feed(body, feed)
        elseif config.format == "plain"
            parse_plain_feed(body, feed)
        else
            @warn "Unknown feed format" format=config.format
            IOC[]
        end
        
        # Filter by configured types
        if !isempty(config.ioc_types)
            iocs = filter(i -> i.ioc_type in config.ioc_types, iocs)
        end
        
        # Filter by confidence
        iocs = filter(i -> i.confidence >= config.min_confidence, iocs)
        
        return iocs
        
    catch e
        @error "Feed fetch error" feed=feed.name error=e
        return IOC[]
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# FEED PARSERS
# ══════════════════════════════════════════════════════════════════════════════

"""
Parse JSON feed.
"""
function parse_json_feed(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        # Handle different JSON structures
        items = if haskey(data, "indicators")
            data["indicators"]
        elseif haskey(data, "iocs")
            data["iocs"]
        elseif haskey(data, "data")
            data["data"]
        elseif isa(data, Vector)
            data
        else
            @warn "Unknown JSON structure" feed=feed.name
            return IOC[]
        end
        
        for item in items
            ioc = parse_json_ioc(item, feed)
            !isnothing(ioc) && push!(iocs, ioc)
        end
        
    catch e
        @error "JSON parse error" feed=feed.name error=e
    end
    
    return iocs
end

"""
Parse single IOC from JSON.
"""
function parse_json_ioc(item::Any, feed::ThreatFeed)::Union{IOC, Nothing}
    try
        # Extract value
        value = if haskey(item, "indicator")
            item["indicator"]
        elseif haskey(item, "value")
            item["value"]
        elseif haskey(item, "ioc")
            item["ioc"]
        else
            return nothing
        end
        
        # Detect type
        ioc_type = if haskey(item, "type")
            parse_ioc_type_string(item["type"])
        else
            detect_ioc_type(value)
        end
        
        if isnothing(ioc_type)
            return nothing
        end
        
        # Extract metadata
        confidence = get(item, "confidence", 0.5)
        if isa(confidence, String)
            confidence = parse(Float64, confidence) / 100.0
        end
        
        tags = get(item, "tags", String[])
        if isa(tags, String)
            tags = [tags]
        end
        
        # Create IOC
        return create_ioc(ioc_type, value;
            source=feed.name,
            source_ref=get(item, "id", ""),
            confidence=confidence,
            tags=tags
        )
        
    catch e
        @debug "Failed to parse IOC" error=e
        return nothing
    end
end

"""
Parse IOC type from string.
"""
function parse_ioc_type_string(type_str::String)::Union{IOCType, Nothing}
    lower = lowercase(strip(type_str))
    
    type_map = Dict(
        "ip" => IOC_IP,
        "ipv4" => IOC_IP,
        "ipv6" => IOC_IP,
        "ip-dst" => IOC_IP,
        "ip-src" => IOC_IP,
        "domain" => IOC_DOMAIN,
        "hostname" => IOC_DOMAIN,
        "url" => IOC_URL,
        "uri" => IOC_URL,
        "md5" => IOC_HASH_MD5,
        "sha1" => IOC_HASH_SHA1,
        "sha256" => IOC_HASH_SHA256,
        "sha-256" => IOC_HASH_SHA256,
        "email" => IOC_EMAIL,
        "email-src" => IOC_EMAIL,
        "cve" => IOC_CVE,
        "vulnerability" => IOC_CVE,
        "ja3" => IOC_JA3,
        "ja3-fingerprint" => IOC_JA3
    )
    
    return get(type_map, lower, nothing)
end

"""
Parse CSV feed.
"""
function parse_csv_feed(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    lines = split(body, '\n')
    
    # Try to detect header
    header = String[]
    start_line = 1
    
    if !isempty(lines)
        first_line = lines[1]
        if contains(first_line, "indicator") || contains(first_line, "ioc") || contains(first_line, "value")
            header = [lowercase(strip(h)) for h in split(first_line, ',')]
            start_line = 2
        end
    end
    
    for i in start_line:length(lines)
        line = strip(lines[i])
        isempty(line) && continue
        startswith(line, '#') && continue
        
        parts = split(line, ',')
        
        if !isempty(header)
            # Parse with header
            value_idx = findfirst(h -> h in ["indicator", "ioc", "value", "ip", "domain"], header)
            if !isnothing(value_idx) && value_idx <= length(parts)
                value = strip(parts[value_idx])
                ioc = parse_ioc(value; source=feed.name)
                !isnothing(ioc) && push!(iocs, ioc)
            end
        else
            # Assume first column is IOC
            value = strip(parts[1])
            ioc = parse_ioc(value; source=feed.name)
            !isnothing(ioc) && push!(iocs, ioc)
        end
    end
    
    return iocs
end

"""
Parse plain text feed (one IOC per line).
"""
function parse_plain_feed(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    for line in split(body, '\n')
        line = strip(line)
        isempty(line) && continue
        startswith(line, '#') && continue
        
        ioc = parse_ioc(line; source=feed.name)
        !isnothing(ioc) && push!(iocs, ioc)
    end
    
    return iocs
end

"""
Parse STIX feed.
"""
function parse_stix_feed(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        # STIX 2.x format
        objects = get(data, "objects", [])
        
        for obj in objects
            obj_type = get(obj, "type", "")
            
            if obj_type == "indicator"
                pattern = get(obj, "pattern", "")
                ioc = parse_stix_pattern(pattern, feed)
                !isnothing(ioc) && push!(iocs, ioc)
            end
        end
        
    catch e
        @error "STIX parse error" feed=feed.name error=e
    end
    
    return iocs
end

"""
Parse STIX pattern to IOC.
"""
function parse_stix_pattern(pattern::String, feed::ThreatFeed)::Union{IOC, Nothing}
    # Simple pattern parsing
    # [ipv4-addr:value = '1.2.3.4']
    # [domain-name:value = 'example.com']
    # [file:hashes.MD5 = 'abc123...']
    
    try
        # Extract type and value
        if contains(pattern, "ipv4-addr")
            m = match(r"'([^']+)'", pattern)
            if !isnothing(m)
                return create_ioc(IOC_IP, m.captures[1]; source=feed.name)
            end
        elseif contains(pattern, "domain-name")
            m = match(r"'([^']+)'", pattern)
            if !isnothing(m)
                return create_ioc(IOC_DOMAIN, m.captures[1]; source=feed.name)
            end
        elseif contains(pattern, "url:value")
            m = match(r"'([^']+)'", pattern)
            if !isnothing(m)
                return create_ioc(IOC_URL, m.captures[1]; source=feed.name)
            end
        elseif contains(pattern, "MD5")
            m = match(r"'([a-fA-F0-9]{32})'", pattern)
            if !isnothing(m)
                return create_ioc(IOC_HASH_MD5, m.captures[1]; source=feed.name)
            end
        elseif contains(pattern, "SHA-256") || contains(pattern, "SHA256")
            m = match(r"'([a-fA-F0-9]{64})'", pattern)
            if !isnothing(m)
                return create_ioc(IOC_HASH_SHA256, m.captures[1]; source=feed.name)
            end
        end
        
    catch e
        @debug "STIX pattern parse error" pattern=pattern error=e
    end
    
    return nothing
end
