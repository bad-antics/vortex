"""
IOC enrichment providers for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# ENRICHMENT TYPES
# ══════════════════════════════════════════════════════════════════════════════

"""
Enrichment data types.
"""
@enum EnrichmentType begin
    ENRICHMENT_GEOIP
    ENRICHMENT_WHOIS
    ENRICHMENT_DNS
    ENRICHMENT_PASSIVE_DNS
    ENRICHMENT_ASN
    ENRICHMENT_REPUTATION
    ENRICHMENT_SANDBOX
    ENRICHMENT_CERTIFICATE
end

"""
    GeoIPData

Geographic information for IP addresses.
"""
struct GeoIPData
    country_code::String
    country_name::String
    region::String
    city::String
    latitude::Float64
    longitude::Float64
    asn::Int
    org::String
    isp::String
end

"""
    WHOISData

WHOIS registration information.
"""
struct WHOISData
    registrar::String
    registrant_name::String
    registrant_org::String
    registrant_country::String
    creation_date::Union{DateTime, Nothing}
    expiration_date::Union{DateTime, Nothing}
    updated_date::Union{DateTime, Nothing}
    name_servers::Vector{String}
    status::Vector{String}
    raw_text::String
end

"""
    DNSData

DNS resolution information.
"""
struct DNSData
    a_records::Vector{String}
    aaaa_records::Vector{String}
    mx_records::Vector{String}
    txt_records::Vector{String}
    ns_records::Vector{String}
    cname_records::Vector{String}
    soa_record::String
    ttl::Int
    query_time::DateTime
end

"""
    PassiveDNSRecord

Historical DNS record.
"""
struct PassiveDNSRecord
    query::String
    answer::String
    record_type::String
    first_seen::DateTime
    last_seen::DateTime
    count::Int
    source::String
end

"""
    ASNData

Autonomous System information.
"""
struct ASNData
    asn::Int
    name::String
    description::String
    country::String
    registry::String
    allocated::Union{DateTime, Nothing}
    prefixes::Vector{String}
    peers::Vector{Int}
end

"""
    ReputationData

Reputation scoring from multiple sources.
"""
struct ReputationData
    source::String
    score::Float64  # 0-100, higher = more malicious
    category::String
    detected::Bool
    detection_count::Int
    total_engines::Int
    first_seen::Union{DateTime, Nothing}
    last_seen::Union{DateTime, Nothing}
    tags::Vector{String}
end

"""
    CertificateData

SSL/TLS certificate information.
"""
struct CertificateData
    subject::String
    issuer::String
    serial_number::String
    valid_from::DateTime
    valid_to::DateTime
    signature_algorithm::String
    fingerprint_sha1::String
    fingerprint_sha256::String
    san_domains::Vector{String}
    is_valid::Bool
end

# ══════════════════════════════════════════════════════════════════════════════
# ENRICHMENT PROVIDER
# ══════════════════════════════════════════════════════════════════════════════

"""
    EnrichmentProvider

Configuration for enrichment data source.
"""
struct EnrichmentProvider
    id::UUID
    name::String
    provider_type::EnrichmentType
    enabled::Bool
    
    # API configuration
    api_url::String
    api_key::String
    headers::Dict{String, String}
    
    # Rate limiting
    rate_limit::Int  # Requests per minute
    timeout::Int     # Seconds
    
    # Capabilities
    supported_types::Vector{IOCType}
    
    # Caching
    cache_ttl_seconds::Int
end

"""
Create GeoIP enrichment provider (ip-api.com - free tier).
"""
function geoip_provider(;api_key::String="")::EnrichmentProvider
    return EnrichmentProvider(
        uuid4(),
        "IP-API GeoIP",
        ENRICHMENT_GEOIP,
        true,
        "http://ip-api.com/json/",
        api_key,
        Dict{String, String}(),
        45,  # Free tier limit
        10,
        [IOC_IP],
        3600  # 1 hour cache
    )
end

"""
Create WHOIS enrichment provider.
"""
function whois_provider(;api_url::String="https://whois.iana.org/", 
                        api_key::String="")::EnrichmentProvider
    return EnrichmentProvider(
        uuid4(),
        "WHOIS Lookup",
        ENRICHMENT_WHOIS,
        true,
        api_url,
        api_key,
        Dict{String, String}(),
        30,
        15,
        [IOC_DOMAIN, IOC_IP],
        7200  # 2 hour cache
    )
end

"""
Create VirusTotal enrichment provider.
"""
function virustotal_enrichment_provider(api_key::String)::EnrichmentProvider
    return EnrichmentProvider(
        uuid4(),
        "VirusTotal",
        ENRICHMENT_REPUTATION,
        true,
        "https://www.virustotal.com/api/v3/",
        api_key,
        Dict("x-apikey" => api_key),
        4,  # Free tier: 4 requests/minute
        30,
        [IOC_IP, IOC_DOMAIN, IOC_URL, IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256],
        3600
    )
end

"""
Create AbuseIPDB enrichment provider.
"""
function abuseipdb_provider(api_key::String)::EnrichmentProvider
    return EnrichmentProvider(
        uuid4(),
        "AbuseIPDB",
        ENRICHMENT_REPUTATION,
        true,
        "https://api.abuseipdb.com/api/v2/check",
        api_key,
        Dict("Key" => api_key, "Accept" => "application/json"),
        1000,  # 1000/day free
        15,
        [IOC_IP],
        3600
    )
end

"""
Create Shodan enrichment provider.
"""
function shodan_enrichment_provider(api_key::String)::EnrichmentProvider
    return EnrichmentProvider(
        uuid4(),
        "Shodan",
        ENRICHMENT_REPUTATION,
        true,
        "https://api.shodan.io/",
        api_key,
        Dict{String, String}(),
        1,  # Varies by plan
        30,
        [IOC_IP],
        3600
    )
end

"""
Create passive DNS provider (CIRCL).
"""
function circl_pdns_provider(;username::String="", password::String="")::EnrichmentProvider
    headers = Dict{String, String}()
    if !isempty(username) && !isempty(password)
        auth = Base64.base64encode("$username:$password")
        headers["Authorization"] = "Basic $auth"
    end
    
    return EnrichmentProvider(
        uuid4(),
        "CIRCL Passive DNS",
        ENRICHMENT_PASSIVE_DNS,
        true,
        "https://www.circl.lu/pdns/query/",
        "",
        headers,
        60,
        30,
        [IOC_IP, IOC_DOMAIN],
        7200
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# ENRICHMENT FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

"""
Enrich IP with GeoIP data.
"""
function enrich_geoip(ip::String; provider::EnrichmentProvider=geoip_provider())::Union{GeoIPData, Nothing}
    try
        url = "$(provider.api_url)$ip"
        response = HTTP.get(url; timeout=provider.timeout)
        
        if response.status != 200
            return nothing
        end
        
        data = JSON3.read(String(response.body))
        
        if get(data, :status, "fail") == "fail"
            return nothing
        end
        
        return GeoIPData(
            get(data, :countryCode, ""),
            get(data, :country, ""),
            get(data, :regionName, ""),
            get(data, :city, ""),
            get(data, :lat, 0.0),
            get(data, :lon, 0.0),
            get(data, :as, 0) isa Int ? get(data, :as, 0) : parse(Int, split(string(get(data, :as, "AS0")), " ")[1][3:end]),
            get(data, :org, ""),
            get(data, :isp, "")
        )
    catch e
        @warn "GeoIP enrichment failed" ip exception=e
        return nothing
    end
end

"""
Enrich with WHOIS data (simplified parsing).
"""
function enrich_whois(domain::String)::Union{WHOISData, Nothing}
    try
        # In production, use a proper WHOIS library or API
        # This is a simplified placeholder
        return WHOISData(
            "Unknown",
            "Unknown",
            "Unknown",
            "Unknown",
            nothing,
            nothing,
            nothing,
            String[],
            String[],
            "WHOIS lookup not implemented - use external API"
        )
    catch e
        @warn "WHOIS enrichment failed" domain exception=e
        return nothing
    end
end

"""
Enrich with DNS resolution.
"""
function enrich_dns(domain::String)::Union{DNSData, Nothing}
    try
        # Simplified DNS lookup
        # In production, use DNS.jl or system resolver
        
        return DNSData(
            String[],   # A records
            String[],   # AAAA records
            String[],   # MX records
            String[],   # TXT records
            String[],   # NS records
            String[],   # CNAME records
            "",         # SOA
            0,          # TTL
            now()
        )
    catch e
        @warn "DNS enrichment failed" domain exception=e
        return nothing
    end
end

"""
Enrich IP with VirusTotal data.
"""
function enrich_virustotal_ip(ip::String, 
                              provider::EnrichmentProvider)::Union{ReputationData, Nothing}
    try
        url = "$(provider.api_url)ip_addresses/$ip"
        response = HTTP.get(url; headers=provider.headers, timeout=provider.timeout)
        
        if response.status != 200
            return nothing
        end
        
        data = JSON3.read(String(response.body))
        attrs = get(data, :data, Dict())[:attributes]
        stats = get(attrs, :last_analysis_stats, Dict())
        
        malicious = get(stats, :malicious, 0)
        total = sum(values(stats))
        
        return ReputationData(
            "VirusTotal",
            total > 0 ? (malicious / total) * 100 : 0.0,
            get(attrs, :whois, "Unknown"),
            malicious > 0,
            malicious,
            total,
            nothing,
            nothing,
            String[]
        )
    catch e
        @warn "VirusTotal enrichment failed" ip exception=e
        return nothing
    end
end

"""
Enrich file hash with VirusTotal data.
"""
function enrich_virustotal_hash(hash::String,
                                provider::EnrichmentProvider)::Union{ReputationData, Nothing}
    try
        url = "$(provider.api_url)files/$hash"
        response = HTTP.get(url; headers=provider.headers, timeout=provider.timeout)
        
        if response.status != 200
            return nothing
        end
        
        data = JSON3.read(String(response.body))
        attrs = get(data, :data, Dict())[:attributes]
        stats = get(attrs, :last_analysis_stats, Dict())
        
        malicious = get(stats, :malicious, 0)
        suspicious = get(stats, :suspicious, 0)
        total = sum(values(stats))
        
        tags = String[]
        if haskey(attrs, :tags)
            tags = String.(attrs[:tags])
        end
        
        return ReputationData(
            "VirusTotal",
            total > 0 ? ((malicious + suspicious) / total) * 100 : 0.0,
            get(attrs, :type_description, "Unknown"),
            malicious > 0,
            malicious + suspicious,
            total,
            nothing,
            nothing,
            tags
        )
    catch e
        @warn "VirusTotal hash enrichment failed" hash exception=e
        return nothing
    end
end

"""
Enrich IP with AbuseIPDB data.
"""
function enrich_abuseipdb(ip::String,
                          provider::EnrichmentProvider)::Union{ReputationData, Nothing}
    try
        url = "$(provider.api_url)?ipAddress=$ip&maxAgeInDays=90"
        response = HTTP.get(url; headers=provider.headers, timeout=provider.timeout)
        
        if response.status != 200
            return nothing
        end
        
        data = JSON3.read(String(response.body))
        result = get(data, :data, Dict())
        
        return ReputationData(
            "AbuseIPDB",
            get(result, :abuseConfidenceScore, 0.0),
            get(result, :usageType, "Unknown"),
            get(result, :abuseConfidenceScore, 0) > 0,
            get(result, :totalReports, 0),
            0,
            nothing,
            nothing,
            String[]
        )
    catch e
        @warn "AbuseIPDB enrichment failed" ip exception=e
        return nothing
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# ENRICHMENT RESULT
# ══════════════════════════════════════════════════════════════════════════════

"""
    EnrichmentResult

Combined enrichment data for an IOC.
"""
struct EnrichmentResult
    ioc_id::UUID
    ioc_value::String
    ioc_type::IOCType
    enriched_at::DateTime
    
    # Data from various sources
    geoip::Union{GeoIPData, Nothing}
    whois::Union{WHOISData, Nothing}
    dns::Union{DNSData, Nothing}
    passive_dns::Vector{PassiveDNSRecord}
    asn::Union{ASNData, Nothing}
    reputation::Vector{ReputationData}
    certificates::Vector{CertificateData}
    
    # Computed
    combined_reputation_score::Float64
    tags::Vector{String}
    summary::String
end

"""
Full enrichment of an IOC.
"""
function full_enrich(ioc::IOC; 
                    providers::Vector{EnrichmentProvider}=EnrichmentProvider[])::EnrichmentResult
    
    geoip = nothing
    whois = nothing
    dns = nothing
    passive_dns = PassiveDNSRecord[]
    asn = nothing
    reputation = ReputationData[]
    certificates = CertificateData[]
    
    # Enrich based on IOC type
    if ioc.ioc_type == IOC_IP
        geoip = enrich_geoip(ioc.value)
        
        for provider in providers
            if provider.provider_type == ENRICHMENT_REPUTATION && IOC_IP in provider.supported_types
                if contains(lowercase(provider.name), "virustotal")
                    rep = enrich_virustotal_ip(ioc.value, provider)
                    rep !== nothing && push!(reputation, rep)
                elseif contains(lowercase(provider.name), "abuseipdb")
                    rep = enrich_abuseipdb(ioc.value, provider)
                    rep !== nothing && push!(reputation, rep)
                end
            end
        end
        
    elseif ioc.ioc_type == IOC_DOMAIN
        dns = enrich_dns(ioc.value)
        whois = enrich_whois(ioc.value)
        
    elseif ioc.ioc_type in [IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256]
        for provider in providers
            if provider.provider_type == ENRICHMENT_REPUTATION
                if contains(lowercase(provider.name), "virustotal")
                    rep = enrich_virustotal_hash(ioc.value, provider)
                    rep !== nothing && push!(reputation, rep)
                end
            end
        end
    end
    
    # Calculate combined reputation score
    combined_score = if isempty(reputation)
        0.0
    else
        mean([r.score for r in reputation])
    end
    
    # Collect all tags
    all_tags = Set(ioc.tags)
    for rep in reputation
        union!(all_tags, Set(rep.tags))
    end
    
    # Generate summary
    summary = generate_enrichment_summary(ioc, geoip, whois, dns, reputation)
    
    return EnrichmentResult(
        ioc.id,
        ioc.value,
        ioc.ioc_type,
        now(),
        geoip,
        whois,
        dns,
        passive_dns,
        asn,
        reputation,
        certificates,
        combined_score,
        collect(all_tags),
        summary
    )
end

"""
Generate human-readable enrichment summary.
"""
function generate_enrichment_summary(ioc::IOC,
                                    geoip::Union{GeoIPData, Nothing},
                                    whois::Union{WHOISData, Nothing},
                                    dns::Union{DNSData, Nothing},
                                    reputation::Vector{ReputationData})::String
    parts = String[]
    
    push!(parts, "**$(ioc.ioc_type):** `$(ioc.value)`")
    
    # GeoIP info
    if geoip !== nothing
        push!(parts, "**Location:** $(geoip.city), $(geoip.country_name) ($(geoip.country_code))")
        push!(parts, "**ASN:** $(geoip.asn) - $(geoip.org)")
    end
    
    # WHOIS info
    if whois !== nothing && whois.registrar != "Unknown"
        push!(parts, "**Registrar:** $(whois.registrar)")
        if whois.creation_date !== nothing
            push!(parts, "**Created:** $(whois.creation_date)")
        end
    end
    
    # Reputation
    if !isempty(reputation)
        for rep in reputation
            status = rep.detected ? "⚠️ DETECTED" : "✓ Clean"
            push!(parts, "**$(rep.source):** $status ($(rep.detection_count)/$(rep.total_engines))")
        end
    end
    
    return join(parts, "\n")
end
