"""
Pre-configured threat feed providers for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# ALIENVAULT OTX
# ══════════════════════════════════════════════════════════════════════════════

"""
Create AlienVault OTX feed.
"""
function alienvault_otx_feed(api_key::String;
                            pulse_days::Int=30,
                            tags::Vector{String}=["otx"])::ThreatFeed
    
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    
    config = FeedConfig(
        url,
        api_key,
        Dict(
            "X-OTX-API-KEY" => api_key,
            "Content-Type" => "application/json"
        ),
        Hour(1),
        120,
        "json",
        :otx_parser,
        IOCType[],
        0.0,
        30,
        true
    )
    
    return create_feed("AlienVault OTX", "alienvault", config; tags=tags)
end

"""
Create AlienVault OTX pulse feed for specific pulse.
"""
function alienvault_otx_pulse(api_key::String, pulse_id::String;
                             tags::Vector{String}=["otx"])::ThreatFeed
    
    url = "https://otx.alienvault.com/api/v1/pulses/$(pulse_id)/indicators"
    
    config = FeedConfig(
        url,
        api_key,
        Dict(
            "X-OTX-API-KEY" => api_key,
            "Content-Type" => "application/json"
        ),
        Hour(6),
        60,
        "json",
        :otx_parser,
        IOCType[],
        0.0,
        30,
        true
    )
    
    return create_feed("OTX Pulse: $(pulse_id)", "alienvault", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# ABUSE.CH FEEDS
# ══════════════════════════════════════════════════════════════════════════════

"""
Create Abuse.ch URLhaus feed.
"""
function urlhaus_feed(;tags::Vector{String}=["abuse.ch", "malware"])::ThreatFeed
    url = "https://urlhaus.abuse.ch/downloads/json/"
    
    config = FeedConfig(
        url,
        nothing,
        Dict("Content-Type" => "application/json"),
        Minute(15),
        60,
        "json",
        :urlhaus_parser,
        [IOC_URL, IOC_DOMAIN],
        0.0,
        60,
        true
    )
    
    return create_feed("URLhaus", "abuse.ch", config; tags=tags)
end

"""
Create Abuse.ch Feodo Tracker feed.
"""
function feodo_tracker_feed(;tags::Vector{String}=["abuse.ch", "botnet", "c2"])::ThreatFeed
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    
    config = FeedConfig(
        url,
        nothing,
        Dict("Content-Type" => "application/json"),
        Hour(1),
        60,
        "json",
        :feodo_parser,
        [IOC_IP],
        0.0,
        60,
        true
    )
    
    return create_feed("Feodo Tracker", "abuse.ch", config; tags=tags)
end

"""
Create Abuse.ch Malware Bazaar feed.
"""
function malware_bazaar_feed(;days::Int=1, tags::Vector{String}=["abuse.ch", "malware"])::ThreatFeed
    url = "https://bazaar.abuse.ch/export/json/recent/"
    
    config = FeedConfig(
        url,
        nothing,
        Dict("Content-Type" => "application/json"),
        Hour(1),
        120,
        "json",
        :bazaar_parser,
        [IOC_HASH_SHA256, IOC_HASH_MD5],
        0.0,
        30,
        true
    )
    
    return create_feed("Malware Bazaar", "abuse.ch", config; tags=tags)
end

"""
Create Abuse.ch SSL Blocklist feed.
"""
function ssl_blocklist_feed(;tags::Vector{String}=["abuse.ch", "ssl", "c2"])::ThreatFeed
    url = "https://sslbl.abuse.ch/blacklist/sslblacklist.json"
    
    config = FeedConfig(
        url,
        nothing,
        Dict("Content-Type" => "application/json"),
        Hour(6),
        60,
        "json",
        :sslbl_parser,
        [IOC_IP, IOC_HASH_SHA1],
        0.0,
        60,
        true
    )
    
    return create_feed("SSL Blocklist", "abuse.ch", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# MISP FEED
# ══════════════════════════════════════════════════════════════════════════════

"""
Create MISP feed.
"""
function misp_feed(base_url::String, api_key::String;
                  event_limit::Int=100,
                  tags::Vector{String}=["misp"])::ThreatFeed
    
    url = "$(rstrip(base_url, '/'))/events/restSearch"
    
    config = FeedConfig(
        url,
        api_key,
        Dict(
            "Authorization" => api_key,
            "Accept" => "application/json",
            "Content-Type" => "application/json"
        ),
        Hour(1),
        120,
        "json",
        :misp_parser,
        IOCType[],
        0.0,
        60,
        true
    )
    
    return create_feed("MISP Feed", "misp", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# VIRUSTOTAL
# ══════════════════════════════════════════════════════════════════════════════

"""
Create VirusTotal hunting feed.
"""
function virustotal_feed(api_key::String;
                        filter::String="",
                        tags::Vector{String}=["virustotal"])::ThreatFeed
    
    url = "https://www.virustotal.com/api/v3/intelligence/hunting_notifications"
    
    config = FeedConfig(
        url,
        api_key,
        Dict(
            "x-apikey" => api_key,
            "Accept" => "application/json"
        ),
        Hour(1),
        60,
        "json",
        :vt_parser,
        [IOC_HASH_SHA256],
        0.0,
        4,  # VT rate limits
        true
    )
    
    return create_feed("VirusTotal", "virustotal", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# SHODAN
# ══════════════════════════════════════════════════════════════════════════════

"""
Create Shodan alerts feed.
"""
function shodan_feed(api_key::String;
                    tags::Vector{String}=["shodan", "exposure"])::ThreatFeed
    
    url = "https://api.shodan.io/shodan/alerts"
    
    config = FeedConfig(
        url * "?key=$(api_key)",
        api_key,
        Dict("Accept" => "application/json"),
        Hour(1),
        60,
        "json",
        :shodan_parser,
        [IOC_IP],
        0.0,
        60,
        true
    )
    
    return create_feed("Shodan Alerts", "shodan", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# CENSYS
# ══════════════════════════════════════════════════════════════════════════════

"""
Create Censys search feed.
"""
function censys_feed(api_id::String, api_secret::String;
                    query::String="",
                    tags::Vector{String}=["censys"])::ThreatFeed
    
    url = "https://search.censys.io/api/v2/hosts/search"
    
    auth = base64encode("$(api_id):$(api_secret)")
    
    config = FeedConfig(
        url,
        nothing,
        Dict(
            "Authorization" => "Basic $(auth)",
            "Accept" => "application/json"
        ),
        Hour(6),
        120,
        "json",
        :censys_parser,
        [IOC_IP],
        0.0,
        10,
        true
    )
    
    return create_feed("Censys", "censys", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# EMERGING THREATS
# ══════════════════════════════════════════════════════════════════════════════

"""
Create Emerging Threats compromised IPs feed.
"""
function emerging_threats_feed(;tags::Vector{String}=["et", "compromised"])::ThreatFeed
    url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
    
    config = FeedConfig(
        url,
        nothing,
        Dict{String, String}(),
        Hour(6),
        60,
        "plain",
        :plain_parser,
        [IOC_IP],
        0.5,
        60,
        true
    )
    
    return create_feed("Emerging Threats", "emergingthreats", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# BLOCKLIST.DE
# ══════════════════════════════════════════════════════════════════════════════

"""
Create Blocklist.de all attacks feed.
"""
function blocklist_de_feed(;tags::Vector{String}=["blocklist", "attacks"])::ThreatFeed
    url = "https://lists.blocklist.de/lists/all.txt"
    
    config = FeedConfig(
        url,
        nothing,
        Dict{String, String}(),
        Hour(1),
        60,
        "plain",
        :plain_parser,
        [IOC_IP],
        0.6,
        60,
        true
    )
    
    return create_feed("Blocklist.de", "blocklist.de", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# SPAMHAUS
# ══════════════════════════════════════════════════════════════════════════════

"""
Create Spamhaus DROP feed.
"""
function spamhaus_drop_feed(;tags::Vector{String}=["spamhaus", "drop"])::ThreatFeed
    url = "https://www.spamhaus.org/drop/drop.txt"
    
    config = FeedConfig(
        url,
        nothing,
        Dict{String, String}(),
        Hour(12),
        60,
        "plain",
        :spamhaus_parser,
        [IOC_CIDR],
        0.9,
        60,
        true
    )
    
    return create_feed("Spamhaus DROP", "spamhaus", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# OPENPHISH
# ══════════════════════════════════════════════════════════════════════════════

"""
Create OpenPhish feed.
"""
function openphish_feed(;tags::Vector{String}=["phishing"])::ThreatFeed
    url = "https://openphish.com/feed.txt"
    
    config = FeedConfig(
        url,
        nothing,
        Dict{String, String}(),
        Hour(1),
        60,
        "plain",
        :plain_parser,
        [IOC_URL],
        0.7,
        60,
        true
    )
    
    return create_feed("OpenPhish", "openphish", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# PHISHTANK
# ══════════════════════════════════════════════════════════════════════════════

"""
Create PhishTank feed.
"""
function phishtank_feed(api_key::String;
                       tags::Vector{String}=["phishing"])::ThreatFeed
    
    url = "http://data.phishtank.com/data/$(api_key)/online-valid.json"
    
    config = FeedConfig(
        url,
        api_key,
        Dict("Accept" => "application/json"),
        Hour(1),
        120,
        "json",
        :phishtank_parser,
        [IOC_URL],
        0.8,
        60,
        true
    )
    
    return create_feed("PhishTank", "phishtank", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# CUSTOM FEED
# ══════════════════════════════════════════════════════════════════════════════

"""
Create custom feed from URL.
"""
function custom_feed(name::String, url::String;
                    format::String="json",
                    api_key::Union{String, Nothing}=nothing,
                    poll_interval::Period=Hour(1),
                    ioc_types::Vector{IOCType}=IOCType[],
                    tags::Vector{String}=String[])::ThreatFeed
    
    headers = Dict{String, String}()
    if !isnothing(api_key)
        headers["Authorization"] = "Bearer $api_key"
    end
    
    config = FeedConfig(
        url,
        api_key,
        headers,
        poll_interval,
        60,
        format,
        :default_parser,
        ioc_types,
        0.0,
        60,
        true
    )
    
    return create_feed(name, "custom", config; tags=tags)
end

# ══════════════════════════════════════════════════════════════════════════════
# HELPER FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

"""
Base64 encode string.
"""
function base64encode(s::String)::String
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    data = Vector{UInt8}(s)
    result = Char[]
    
    for i in 1:3:length(data)
        b1 = data[i]
        b2 = i + 1 <= length(data) ? data[i+1] : 0x00
        b3 = i + 2 <= length(data) ? data[i+2] : 0x00
        
        push!(result, alphabet[(b1 >> 2) + 1])
        push!(result, alphabet[((b1 & 0x03) << 4 | (b2 >> 4)) + 1])
        
        if i + 1 <= length(data)
            push!(result, alphabet[((b2 & 0x0f) << 2 | (b3 >> 6)) + 1])
        else
            push!(result, '=')
        end
        
        if i + 2 <= length(data)
            push!(result, alphabet[(b3 & 0x3f) + 1])
        else
            push!(result, '=')
        end
    end
    
    return String(result)
end
