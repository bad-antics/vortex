"""
Provider-specific feed parsers for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# ALIENVAULT OTX PARSER
# ══════════════════════════════════════════════════════════════════════════════

"""
Parse AlienVault OTX response.
"""
function parse_otx_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        # Handle pulse list response
        pulses = get(data, "results", [])
        
        for pulse in pulses
            pulse_name = get(pulse, "name", "Unknown")
            indicators = get(pulse, "indicators", [])
            
            for ind in indicators
                ioc = parse_otx_indicator(ind, feed, pulse_name)
                !isnothing(ioc) && push!(iocs, ioc)
            end
        end
        
    catch e
        @error "OTX parse error" error=e
    end
    
    return iocs
end

"""
Parse single OTX indicator.
"""
function parse_otx_indicator(ind::Any, feed::ThreatFeed, pulse_name::String)::Union{IOC, Nothing}
    try
        indicator = get(ind, "indicator", "")
        ind_type = get(ind, "type", "")
        
        ioc_type = parse_otx_type(ind_type)
        if isnothing(ioc_type)
            return nothing
        end
        
        return create_ioc(ioc_type, indicator;
            source=feed.name,
            source_ref=pulse_name,
            tags=["otx", pulse_name]
        )
        
    catch e
        @debug "OTX indicator parse error" error=e
        return nothing
    end
end

"""
Convert OTX type to IOCType.
"""
function parse_otx_type(otx_type::String)::Union{IOCType, Nothing}
    type_map = Dict(
        "IPv4" => IOC_IP,
        "IPv6" => IOC_IP,
        "domain" => IOC_DOMAIN,
        "hostname" => IOC_DOMAIN,
        "URL" => IOC_URL,
        "URI" => IOC_URL,
        "FileHash-MD5" => IOC_HASH_MD5,
        "FileHash-SHA1" => IOC_HASH_SHA1,
        "FileHash-SHA256" => IOC_HASH_SHA256,
        "email" => IOC_EMAIL,
        "CVE" => IOC_CVE,
        "CIDR" => IOC_CIDR,
        "FilePath" => IOC_FILE_PATH,
        "Mutex" => IOC_MUTEX,
        "YARA" => IOC_YARA_RULE
    )
    
    return get(type_map, otx_type, nothing)
end

# ══════════════════════════════════════════════════════════════════════════════
# ABUSE.CH PARSERS
# ══════════════════════════════════════════════════════════════════════════════

"""
Parse URLhaus response.
"""
function parse_urlhaus_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        urls = get(data, "urls", [])
        
        for url_data in urls
            url = get(url_data, "url", "")
            if isempty(url)
                continue
            end
            
            tags = String["urlhaus", "malware"]
            
            threat = get(url_data, "threat", "")
            !isempty(threat) && push!(tags, threat)
            
            url_status = get(url_data, "url_status", "")
            
            confidence = url_status == "online" ? 0.9 : 0.6
            
            ioc = create_ioc(IOC_URL, url;
                source=feed.name,
                source_ref=get(url_data, "id", ""),
                confidence=confidence,
                tags=tags
            )
            
            push!(iocs, ioc)
        end
        
    catch e
        @error "URLhaus parse error" error=e
    end
    
    return iocs
end

"""
Parse Feodo Tracker response.
"""
function parse_feodo_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        for item in data
            ip = get(item, "ip_address", "")
            if isempty(ip)
                continue
            end
            
            malware = get(item, "malware", "unknown")
            port = get(item, "port", "")
            
            tags = String["feodo", "c2", "botnet"]
            !isempty(malware) && push!(tags, lowercase(malware))
            
            context = Dict{String, Any}(
                "port" => port,
                "malware" => malware,
                "status" => get(item, "status", "")
            )
            
            ioc = create_ioc(IOC_IP, ip;
                source=feed.name,
                confidence=0.9,
                tags=tags,
                context=context
            )
            
            push!(iocs, ioc)
        end
        
    catch e
        @error "Feodo parse error" error=e
    end
    
    return iocs
end

"""
Parse Malware Bazaar response.
"""
function parse_bazaar_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        samples = get(data, "data", [])
        
        for sample in samples
            sha256 = get(sample, "sha256_hash", "")
            if isempty(sha256)
                continue
            end
            
            md5 = get(sample, "md5_hash", "")
            sha1 = get(sample, "sha1_hash", "")
            
            tags = String["malware-bazaar", "malware"]
            
            signature = get(sample, "signature", "")
            !isempty(signature) && push!(tags, lowercase(signature))
            
            file_type = get(sample, "file_type", "")
            
            context = Dict{String, Any}(
                "file_type" => file_type,
                "signature" => signature,
                "file_size" => get(sample, "file_size", 0)
            )
            
            # Add SHA256
            push!(iocs, create_ioc(IOC_HASH_SHA256, sha256;
                source=feed.name,
                confidence=0.95,
                tags=tags,
                context=context
            ))
            
            # Add MD5 if present
            if !isempty(md5)
                push!(iocs, create_ioc(IOC_HASH_MD5, md5;
                    source=feed.name,
                    confidence=0.95,
                    tags=tags,
                    context=context
                ))
            end
        end
        
    catch e
        @error "Bazaar parse error" error=e
    end
    
    return iocs
end

# ══════════════════════════════════════════════════════════════════════════════
# MISP PARSER
# ══════════════════════════════════════════════════════════════════════════════

"""
Parse MISP response.
"""
function parse_misp_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        events = if haskey(data, "response")
            data["response"]
        elseif isa(data, Vector)
            data
        else
            [data]
        end
        
        for event_wrapper in events
            event = get(event_wrapper, "Event", event_wrapper)
            
            event_info = get(event, "info", "")
            attributes = get(event, "Attribute", [])
            
            for attr in attributes
                ioc = parse_misp_attribute(attr, feed, event_info)
                !isnothing(ioc) && push!(iocs, ioc)
            end
        end
        
    catch e
        @error "MISP parse error" error=e
    end
    
    return iocs
end

"""
Parse MISP attribute to IOC.
"""
function parse_misp_attribute(attr::Any, feed::ThreatFeed, event_info::String)::Union{IOC, Nothing}
    try
        value = get(attr, "value", "")
        attr_type = get(attr, "type", "")
        
        ioc_type = parse_misp_type(attr_type)
        if isnothing(ioc_type)
            return nothing
        end
        
        # Handle composite types (e.g., "domain|ip")
        if contains(value, "|")
            value = split(value, "|")[1]
        end
        
        category = get(attr, "category", "")
        tags = String["misp", category]
        
        to_ids = get(attr, "to_ids", false)
        confidence = to_ids ? 0.8 : 0.5
        
        return create_ioc(ioc_type, value;
            source=feed.name,
            source_ref=event_info,
            confidence=confidence,
            tags=tags
        )
        
    catch e
        @debug "MISP attribute parse error" error=e
        return nothing
    end
end

"""
Convert MISP type to IOCType.
"""
function parse_misp_type(misp_type::String)::Union{IOCType, Nothing}
    type_map = Dict(
        "ip-src" => IOC_IP,
        "ip-dst" => IOC_IP,
        "ip-src|port" => IOC_IP,
        "ip-dst|port" => IOC_IP,
        "domain" => IOC_DOMAIN,
        "hostname" => IOC_DOMAIN,
        "domain|ip" => IOC_DOMAIN,
        "url" => IOC_URL,
        "uri" => IOC_URL,
        "link" => IOC_URL,
        "md5" => IOC_HASH_MD5,
        "sha1" => IOC_HASH_SHA1,
        "sha256" => IOC_HASH_SHA256,
        "filename|md5" => IOC_HASH_MD5,
        "filename|sha1" => IOC_HASH_SHA1,
        "filename|sha256" => IOC_HASH_SHA256,
        "email" => IOC_EMAIL,
        "email-src" => IOC_EMAIL,
        "email-dst" => IOC_EMAIL,
        "vulnerability" => IOC_CVE,
        "ja3-fingerprint-md5" => IOC_JA3,
        "btc" => IOC_BITCOIN_ADDRESS
    )
    
    return get(type_map, misp_type, nothing)
end

# ══════════════════════════════════════════════════════════════════════════════
# VIRUSTOTAL PARSER
# ══════════════════════════════════════════════════════════════════════════════

"""
Parse VirusTotal response.
"""
function parse_vt_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        items = get(data, "data", [])
        
        for item in items
            attrs = get(item, "attributes", Dict())
            
            sha256 = get(attrs, "sha256", "")
            if isempty(sha256)
                continue
            end
            
            # Calculate confidence based on detection ratio
            stats = get(attrs, "last_analysis_stats", Dict())
            malicious = get(stats, "malicious", 0)
            total = sum(values(stats))
            
            confidence = total > 0 ? malicious / total : 0.5
            
            tags = String["virustotal"]
            
            file_type = get(attrs, "type_description", "")
            !isempty(file_type) && push!(tags, lowercase(file_type))
            
            ioc = create_ioc(IOC_HASH_SHA256, sha256;
                source=feed.name,
                confidence=confidence,
                tags=tags,
                context=Dict{String, Any}(
                    "detections" => malicious,
                    "total_engines" => total
                )
            )
            
            push!(iocs, ioc)
        end
        
    catch e
        @error "VirusTotal parse error" error=e
    end
    
    return iocs
end

# ══════════════════════════════════════════════════════════════════════════════
# PHISHTANK PARSER
# ══════════════════════════════════════════════════════════════════════════════

"""
Parse PhishTank response.
"""
function parse_phishtank_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    try
        data = JSON3.read(body)
        
        for item in data
            url = get(item, "url", "")
            if isempty(url)
                continue
            end
            
            verified = get(item, "verified", "no") == "yes"
            
            target = get(item, "target", "")
            tags = String["phishing"]
            !isempty(target) && push!(tags, lowercase(target))
            
            ioc = create_ioc(IOC_URL, url;
                source=feed.name,
                source_ref=string(get(item, "phish_id", "")),
                confidence=verified ? 0.9 : 0.7,
                tags=tags
            )
            
            push!(iocs, ioc)
        end
        
    catch e
        @error "PhishTank parse error" error=e
    end
    
    return iocs
end

# ══════════════════════════════════════════════════════════════════════════════
# SPAMHAUS PARSER
# ══════════════════════════════════════════════════════════════════════════════

"""
Parse Spamhaus DROP list.
"""
function parse_spamhaus_response(body::String, feed::ThreatFeed)::Vector{IOC}
    iocs = IOC[]
    
    for line in split(body, '\n')
        line = strip(line)
        isempty(line) && continue
        startswith(line, ';') && continue
        
        # Format: "CIDR ; SBL_ID"
        parts = split(line, ';')
        cidr = strip(parts[1])
        
        if validate_cidr(cidr)
            sbl_id = length(parts) > 1 ? strip(parts[2]) : ""
            
            ioc = create_ioc(IOC_CIDR, cidr;
                source=feed.name,
                source_ref=sbl_id,
                confidence=0.95,
                tags=["spamhaus", "drop", "blocklist"]
            )
            
            push!(iocs, ioc)
        end
    end
    
    return iocs
end
