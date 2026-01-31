"""
Export functionality for Vortex.
Supports STIX 2.1, MISP, CSV, JSON, and other formats.
"""

# ══════════════════════════════════════════════════════════════════════════════
# EXPORT FORMATS
# ══════════════════════════════════════════════════════════════════════════════

"""
Export format types.
"""
@enum ExportFormat begin
    FORMAT_STIX
    FORMAT_MISP
    FORMAT_CSV
    FORMAT_JSON
    FORMAT_YARA
    FORMAT_SNORT
    FORMAT_SURICATA
    FORMAT_SIGMA
    FORMAT_OPENIOC
end

"""
    ExportConfig

Configuration for exporting intel.
"""
struct ExportConfig
    format::ExportFormat
    include_metadata::Bool
    include_enrichment::Bool
    pretty_print::Bool
    max_items::Int
    
    # Format-specific options
    stix_bundle::Bool
    misp_galaxy::Bool
    csv_delimiter::Char
    
    # Filtering
    min_confidence::Float64
    min_risk_score::Float64
    ioc_types::Vector{IOCType}
end

"""
Default export configuration.
"""
function default_export_config(format::ExportFormat)::ExportConfig
    return ExportConfig(
        format,
        true,
        false,
        true,
        10000,
        true,
        false,
        ',',
        0.0,
        0.0,
        IOCType[]
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# STIX 2.1 EXPORT
# ══════════════════════════════════════════════════════════════════════════════

"""
Convert IOC type to STIX type.
"""
function ioc_to_stix_type(ioc_type::IOCType)::String
    mapping = Dict(
        IOC_IP => "ipv4-addr",
        IOC_IP_V6 => "ipv6-addr",
        IOC_DOMAIN => "domain-name",
        IOC_URL => "url",
        IOC_HASH_MD5 => "file",
        IOC_HASH_SHA1 => "file",
        IOC_HASH_SHA256 => "file",
        IOC_EMAIL => "email-addr",
        IOC_FILENAME => "file",
        IOC_REGISTRY => "windows-registry-key"
    )
    return get(mapping, ioc_type, "artifact")
end

"""
Export IOC to STIX 2.1 indicator.
"""
function ioc_to_stix(ioc::IOC)::Dict
    stix_type = ioc_to_stix_type(ioc.ioc_type)
    
    # Build pattern
    pattern = if ioc.ioc_type == IOC_IP
        "[ipv4-addr:value = '$(ioc.value)']"
    elseif ioc.ioc_type == IOC_IP_V6
        "[ipv6-addr:value = '$(ioc.value)']"
    elseif ioc.ioc_type == IOC_DOMAIN
        "[domain-name:value = '$(ioc.value)']"
    elseif ioc.ioc_type == IOC_URL
        "[url:value = '$(ioc.value)']"
    elseif ioc.ioc_type == IOC_HASH_MD5
        "[file:hashes.MD5 = '$(ioc.value)']"
    elseif ioc.ioc_type == IOC_HASH_SHA1
        "[file:hashes.'SHA-1' = '$(ioc.value)']"
    elseif ioc.ioc_type == IOC_HASH_SHA256
        "[file:hashes.'SHA-256' = '$(ioc.value)']"
    elseif ioc.ioc_type == IOC_EMAIL
        "[email-addr:value = '$(ioc.value)']"
    else
        "[artifact:payload_bin = '$(ioc.value)']"
    end
    
    # Confidence mapping (STIX uses 0-100)
    confidence = round(Int, ioc.confidence * 100)
    
    return Dict(
        "type" => "indicator",
        "spec_version" => "2.1",
        "id" => "indicator--$(ioc.id)",
        "created" => Dates.format(ioc.first_seen, "yyyy-mm-ddTHH:MM:SS.000Z"),
        "modified" => Dates.format(ioc.last_seen, "yyyy-mm-ddTHH:MM:SS.000Z"),
        "name" => "$(ioc.ioc_type): $(ioc.value)",
        "description" => "IOC from $(ioc.source)",
        "indicator_types" => get_indicator_types(ioc),
        "pattern" => pattern,
        "pattern_type" => "stix",
        "valid_from" => Dates.format(ioc.first_seen, "yyyy-mm-ddTHH:MM:SS.000Z"),
        "confidence" => confidence,
        "labels" => ioc.tags,
        "external_references" => [
            Dict(
                "source_name" => ioc.source,
                "description" => "Original source"
            )
        ]
    )
end

"""
Get STIX indicator types from IOC.
"""
function get_indicator_types(ioc::IOC)::Vector{String}
    types = String[]
    
    for tag in ioc.tags
        tag_lower = lowercase(tag)
        if contains(tag_lower, "malware")
            push!(types, "malicious-activity")
        elseif contains(tag_lower, "c2") || contains(tag_lower, "command")
            push!(types, "malicious-activity")
        elseif contains(tag_lower, "phishing")
            push!(types, "malicious-activity")
        elseif contains(tag_lower, "botnet")
            push!(types, "malicious-activity")
        elseif contains(tag_lower, "apt")
            push!(types, "attribution")
        end
    end
    
    if isempty(types)
        push!(types, "anomalous-activity")
    end
    
    return unique(types)
end

"""
Export to STIX 2.1 bundle.
"""
function export_stix(iocs::Vector{IOC};
                    config::ExportConfig=default_export_config(FORMAT_STIX))::String
    
    # Filter IOCs
    filtered = filter_for_export(iocs, config)
    
    # Convert to STIX objects
    objects = [ioc_to_stix(ioc) for ioc in filtered]
    
    # Build bundle
    bundle = Dict(
        "type" => "bundle",
        "id" => "bundle--$(uuid4())",
        "objects" => objects
    )
    
    if config.pretty_print
        return JSON3.write(bundle; allow_inf=true)
    else
        return JSON3.write(bundle)
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# MISP EXPORT
# ══════════════════════════════════════════════════════════════════════════════

"""
Convert IOC to MISP attribute type.
"""
function ioc_to_misp_type(ioc_type::IOCType)::String
    mapping = Dict(
        IOC_IP => "ip-dst",
        IOC_IP_V6 => "ip-dst",
        IOC_DOMAIN => "domain",
        IOC_URL => "url",
        IOC_HASH_MD5 => "md5",
        IOC_HASH_SHA1 => "sha1",
        IOC_HASH_SHA256 => "sha256",
        IOC_EMAIL => "email",
        IOC_FILENAME => "filename",
        IOC_CVE => "vulnerability",
        IOC_JA3 => "ja3-fingerprint-md5"
    )
    return get(mapping, ioc_type, "text")
end

"""
Export IOC to MISP attribute.
"""
function ioc_to_misp(ioc::IOC)::Dict
    return Dict(
        "uuid" => string(ioc.id),
        "type" => ioc_to_misp_type(ioc.ioc_type),
        "category" => get_misp_category(ioc),
        "value" => ioc.value,
        "timestamp" => Dates.datetime2unix(ioc.first_seen),
        "comment" => "Source: $(ioc.source)",
        "to_ids" => true,
        "Tag" => [Dict("name" => tag) for tag in ioc.tags]
    )
end

"""
Get MISP category from IOC.
"""
function get_misp_category(ioc::IOC)::String
    if ioc.ioc_type in [IOC_IP, IOC_DOMAIN, IOC_URL]
        return "Network activity"
    elseif ioc.ioc_type in [IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256, IOC_FILENAME]
        return "Payload delivery"
    elseif ioc.ioc_type == IOC_CVE
        return "External analysis"
    elseif ioc.ioc_type == IOC_EMAIL
        return "Payload delivery"
    else
        return "Other"
    end
end

"""
Export to MISP event format.
"""
function export_misp(iocs::Vector{IOC};
                    event_info::String="Vortex Export",
                    config::ExportConfig=default_export_config(FORMAT_MISP))::String
    
    filtered = filter_for_export(iocs, config)
    
    attributes = [ioc_to_misp(ioc) for ioc in filtered]
    
    event = Dict(
        "Event" => Dict(
            "uuid" => string(uuid4()),
            "info" => event_info,
            "date" => Dates.format(now(), "yyyy-mm-dd"),
            "threat_level_id" => "2",
            "analysis" => "2",
            "distribution" => "0",
            "Attribute" => attributes
        )
    )
    
    return JSON3.write(event)
end

# ══════════════════════════════════════════════════════════════════════════════
# CSV EXPORT
# ══════════════════════════════════════════════════════════════════════════════

"""
Export to CSV format.
"""
function export_csv(iocs::Vector{IOC};
                   config::ExportConfig=default_export_config(FORMAT_CSV))::String
    
    filtered = filter_for_export(iocs, config)
    
    io = IOBuffer()
    
    # Header
    headers = ["type", "value", "first_seen", "last_seen", "source", 
               "confidence", "risk_score", "severity", "tags"]
    println(io, join(headers, config.csv_delimiter))
    
    # Data rows
    for ioc in filtered
        row = [
            string(ioc.ioc_type),
            escape_csv(ioc.value),
            Dates.format(ioc.first_seen, "yyyy-mm-dd HH:MM:SS"),
            Dates.format(ioc.last_seen, "yyyy-mm-dd HH:MM:SS"),
            escape_csv(ioc.source),
            string(ioc.confidence),
            string(ioc.risk_score),
            string(ioc.severity),
            escape_csv(join(ioc.tags, "|"))
        ]
        println(io, join(row, config.csv_delimiter))
    end
    
    return String(take!(io))
end

"""
Escape CSV field.
"""
function escape_csv(value::String)::String
    if contains(value, ",") || contains(value, "\"") || contains(value, "\n")
        return "\"" * replace(value, "\"" => "\"\"") * "\""
    end
    return value
end

# ══════════════════════════════════════════════════════════════════════════════
# JSON EXPORT
# ══════════════════════════════════════════════════════════════════════════════

"""
Export to JSON format.
"""
function export_json(iocs::Vector{IOC};
                    config::ExportConfig=default_export_config(FORMAT_JSON))::String
    
    filtered = filter_for_export(iocs, config)
    
    data = [Dict(
        "id" => string(ioc.id),
        "type" => string(ioc.ioc_type),
        "value" => ioc.value,
        "first_seen" => string(ioc.first_seen),
        "last_seen" => string(ioc.last_seen),
        "source" => ioc.source,
        "confidence" => ioc.confidence,
        "risk_score" => ioc.risk_score,
        "severity" => ioc.severity,
        "tags" => ioc.tags,
        "related_iocs" => string.(ioc.related_iocs),
        "threat_actors" => ioc.threat_actors,
        "campaigns" => ioc.campaigns
    ) for ioc in filtered]
    
    if config.pretty_print
        return JSON3.write(data)
    else
        return JSON3.write(data)
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# DETECTION RULES EXPORT
# ══════════════════════════════════════════════════════════════════════════════

"""
Export to Snort rules format.
"""
function export_snort(iocs::Vector{IOC};
                     sid_start::Int=1000000)::String
    
    io = IOBuffer()
    sid = sid_start
    
    # Filter to network IOCs
    network_iocs = filter(ioc -> ioc.ioc_type in [IOC_IP, IOC_DOMAIN, IOC_URL], iocs)
    
    for ioc in network_iocs
        if ioc.ioc_type == IOC_IP
            println(io, "alert ip any any -> $(ioc.value) any " *
                       "(msg:\"Vortex: Malicious IP $(ioc.value)\"; " *
                       "sid:$sid; rev:1;)")
        elseif ioc.ioc_type == IOC_DOMAIN
            println(io, "alert dns any any -> any any " *
                       "(msg:\"Vortex: Malicious Domain $(ioc.value)\"; " *
                       "content:\"$(ioc.value)\"; nocase; " *
                       "sid:$sid; rev:1;)")
        end
        sid += 1
    end
    
    return String(take!(io))
end

"""
Export to Suricata rules format.
"""
function export_suricata(iocs::Vector{IOC};
                        sid_start::Int=1000000)::String
    
    io = IOBuffer()
    sid = sid_start
    
    for ioc in iocs
        if ioc.ioc_type == IOC_IP
            println(io, "alert ip any any -> $(ioc.value) any " *
                       "(msg:\"Vortex: Malicious IP\"; " *
                       "reference:url,vortex; " *
                       "classtype:trojan-activity; " *
                       "sid:$sid; rev:1;)")
        elseif ioc.ioc_type == IOC_DOMAIN
            println(io, "alert dns any any -> any any " *
                       "(msg:\"Vortex: Malicious Domain\"; " *
                       "dns.query; content:\"$(ioc.value)\"; nocase; " *
                       "classtype:trojan-activity; " *
                       "sid:$sid; rev:1;)")
        elseif ioc.ioc_type == IOC_URL
            # Extract domain from URL
            domain = try
                match(r"https?://([^/]+)", ioc.value).captures[1]
            catch
                ioc.value
            end
            println(io, "alert http any any -> any any " *
                       "(msg:\"Vortex: Malicious URL\"; " *
                       "http.host; content:\"$domain\"; nocase; " *
                       "classtype:trojan-activity; " *
                       "sid:$sid; rev:1;)")
        end
        sid += 1
    end
    
    return String(take!(io))
end

"""
Export to YARA rules format.
"""
function export_yara(iocs::Vector{IOC}; rule_prefix::String="vortex")::String
    io = IOBuffer()
    
    # Group by type
    md5_hashes = filter(ioc -> ioc.ioc_type == IOC_HASH_MD5, iocs)
    sha1_hashes = filter(ioc -> ioc.ioc_type == IOC_HASH_SHA1, iocs)
    sha256_hashes = filter(ioc -> ioc.ioc_type == IOC_HASH_SHA256, iocs)
    
    if !isempty(sha256_hashes)
        println(io, "rule $(rule_prefix)_sha256_iocs")
        println(io, "{")
        println(io, "    meta:")
        println(io, "        description = \"Vortex SHA256 IOCs\"")
        println(io, "        author = \"Vortex\"")
        println(io, "        date = \"$(Dates.format(now(), "yyyy-mm-dd"))\"")
        println(io, "")
        println(io, "    condition:")
        conditions = ["hash.sha256(0, filesize) == \"$(ioc.value)\"" 
                     for ioc in sha256_hashes[1:min(50, length(sha256_hashes))]]
        println(io, "        $(join(conditions, " or\n        "))")
        println(io, "}")
        println(io, "")
    end
    
    if !isempty(md5_hashes)
        println(io, "rule $(rule_prefix)_md5_iocs")
        println(io, "{")
        println(io, "    meta:")
        println(io, "        description = \"Vortex MD5 IOCs\"")
        println(io, "        author = \"Vortex\"")
        println(io, "    condition:")
        conditions = ["hash.md5(0, filesize) == \"$(ioc.value)\"" 
                     for ioc in md5_hashes[1:min(50, length(md5_hashes))]]
        println(io, "        $(join(conditions, " or\n        "))")
        println(io, "}")
    end
    
    return String(take!(io))
end

"""
Export to Sigma format.
"""
function export_sigma(iocs::Vector{IOC}; title::String="Vortex IOCs")::String
    io = IOBuffer()
    
    println(io, "title: $title")
    println(io, "status: experimental")
    println(io, "description: IOCs exported from Vortex Threat Intelligence")
    println(io, "author: Vortex")
    println(io, "date: $(Dates.format(now(), "yyyy/mm/dd"))")
    println(io, "logsource:")
    println(io, "    category: network_connection")
    println(io, "detection:")
    println(io, "    selection:")
    
    # IPs
    ips = [ioc.value for ioc in iocs if ioc.ioc_type == IOC_IP]
    if !isempty(ips)
        println(io, "        DestinationIp|contains:")
        for ip in ips[1:min(20, length(ips))]
            println(io, "            - '$ip'")
        end
    end
    
    # Domains
    domains = [ioc.value for ioc in iocs if ioc.ioc_type == IOC_DOMAIN]
    if !isempty(domains)
        println(io, "        DestinationHostname|contains:")
        for domain in domains[1:min(20, length(domains))]
            println(io, "            - '$domain'")
        end
    end
    
    println(io, "    condition: selection")
    println(io, "falsepositives:")
    println(io, "    - Unknown")
    println(io, "level: medium")
    
    return String(take!(io))
end

# ══════════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

"""
Filter IOCs for export based on config.
"""
function filter_for_export(iocs::Vector{IOC}, config::ExportConfig)::Vector{IOC}
    filtered = filter(iocs) do ioc
        if ioc.confidence < config.min_confidence
            return false
        end
        if ioc.risk_score < config.min_risk_score
            return false
        end
        if !isempty(config.ioc_types) && !(ioc.ioc_type in config.ioc_types)
            return false
        end
        return true
    end
    
    return filtered[1:min(config.max_items, length(filtered))]
end

"""
Export IOCs to specified format.
"""
function export_intel(iocs::Vector{IOC}, format::ExportFormat;
                     config::Union{ExportConfig, Nothing}=nothing)::String
    
    cfg = config === nothing ? default_export_config(format) : config
    
    if format == FORMAT_STIX
        return export_stix(iocs; config=cfg)
    elseif format == FORMAT_MISP
        return export_misp(iocs; config=cfg)
    elseif format == FORMAT_CSV
        return export_csv(iocs; config=cfg)
    elseif format == FORMAT_JSON
        return export_json(iocs; config=cfg)
    elseif format == FORMAT_YARA
        return export_yara(iocs)
    elseif format == FORMAT_SNORT
        return export_snort(iocs)
    elseif format == FORMAT_SURICATA
        return export_suricata(iocs)
    elseif format == FORMAT_SIGMA
        return export_sigma(iocs)
    else
        error("Unsupported export format: $format")
    end
end

"""
Export IOCs to file.
"""
function export_to_file(iocs::Vector{IOC}, filepath::String, format::ExportFormat;
                       config::Union{ExportConfig, Nothing}=nothing)::Bool
    try
        content = export_intel(iocs, format; config=config)
        write(filepath, content)
        return true
    catch e
        @warn "Export to file failed" filepath exception=e
        return false
    end
end
