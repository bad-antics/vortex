"""
Vortex threat intelligence engine core.
"""

# ══════════════════════════════════════════════════════════════════════════════
# ENGINE CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════

"""
    EngineConfig

Configuration for Vortex engine.
"""
struct EngineConfig
    # Polling
    feed_poll_interval::Period  # How often to poll feeds
    max_concurrent_feeds::Int   # Max parallel feed fetches
    
    # Processing
    batch_size::Int            # IOCs per processing batch
    dedup_window::Period       # Deduplication time window
    
    # Scoring
    default_confidence::Float64
    score_decay_days::Int      # Days until score starts decaying
    
    # Storage
    max_iocs::Int             # Maximum IOCs in memory
    persist_path::String      # Path for persistence
    
    # Alerting
    alert_threshold::Float64  # Minimum score for alerts
    
    # Enrichment
    auto_enrich::Bool         # Auto-enrich new IOCs
    enrichment_providers::Vector{String}
    
    # Misc
    log_level::Symbol
end

"""
Create default engine configuration.
"""
function default_engine_config()::EngineConfig
    return EngineConfig(
        Minute(15),
        5,
        1000,
        Hour(24),
        0.5,
        30,
        1_000_000,
        "vortex_data",
        75.0,
        true,
        ["geoip", "whois"],
        :info
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# VORTEX ENGINE
# ══════════════════════════════════════════════════════════════════════════════

"""
    VortexEngine

Main threat intelligence engine.
"""
mutable struct VortexEngine
    id::UUID
    config::EngineConfig
    
    # Feeds
    feeds::Dict{UUID, ThreatFeed}
    
    # IOC storage
    iocs::Dict{UUID, IOC}
    ioc_index::Dict{String, Vector{UUID}}  # Normalized value -> IOC IDs
    
    # Threat data
    threat_actors::Dict{UUID, ThreatActor}
    campaigns::Dict{UUID, Campaign}
    malware_families::Dict{UUID, MalwareFamily}
    
    # Sightings
    sightings::Vector{Sighting}
    
    # Enrichment cache
    enrichment_cache::Dict{UUID, EnrichmentData}
    
    # Alerts
    alerts::Vector{Alert}
    alert_rules::Vector{AlertRule}
    
    # Statistics
    stats::Dict{String, Any}
    
    # State
    running::Bool
    last_update::DateTime
end

"""
Create new Vortex engine.
"""
function create_vortex_engine(;config::EngineConfig=default_engine_config())::VortexEngine
    return VortexEngine(
        uuid4(),
        config,
        Dict{UUID, ThreatFeed}(),
        Dict{UUID, IOC}(),
        Dict{String, Vector{UUID}}(),
        Dict{UUID, ThreatActor}(),
        Dict{UUID, Campaign}(),
        Dict{UUID, MalwareFamily}(),
        Sighting[],
        Dict{UUID, EnrichmentData}(),
        Alert[],
        AlertRule[],
        Dict{String, Any}(
            "total_iocs" => 0,
            "total_feeds" => 0,
            "last_fetch" => nothing,
            "iocs_processed" => 0,
            "alerts_generated" => 0
        ),
        false,
        now()
    )
end

"""
Start the engine.
"""
function start!(engine::VortexEngine)
    if engine.running
        @warn "Engine already running"
        return
    end
    
    engine.running = true
    engine.last_update = now()
    
    @info "Vortex engine started" engine_id=engine.id
    
    # Initial feed fetch
    for (id, feed) in engine.feeds
        try
            update_feed!(engine, id)
        catch e
            @error "Failed to update feed" feed_id=id error=e
        end
    end
end

"""
Stop the engine.
"""
function stop!(engine::VortexEngine)
    engine.running = false
    @info "Vortex engine stopped" engine_id=engine.id
end

"""
Get engine status.
"""
function status(engine::VortexEngine)::Dict{String, Any}
    return Dict{String, Any}(
        "id" => string(engine.id),
        "running" => engine.running,
        "total_iocs" => length(engine.iocs),
        "total_feeds" => length(engine.feeds),
        "total_alerts" => length(engine.alerts),
        "last_update" => engine.last_update,
        "stats" => engine.stats
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# FEED MANAGEMENT
# ══════════════════════════════════════════════════════════════════════════════

"""
Add feed to engine.
"""
function add_feed!(engine::VortexEngine, feed::ThreatFeed)::UUID
    engine.feeds[feed.id] = feed
    engine.stats["total_feeds"] = length(engine.feeds)
    
    @info "Feed added" feed_id=feed.id feed_name=feed.name
    
    return feed.id
end

"""
Remove feed from engine.
"""
function remove_feed!(engine::VortexEngine, feed_id::UUID)::Bool
    if haskey(engine.feeds, feed_id)
        delete!(engine.feeds, feed_id)
        engine.stats["total_feeds"] = length(engine.feeds)
        return true
    end
    return false
end

"""
Update feed data.
"""
function update_feed!(engine::VortexEngine, feed_id::UUID)
    if !haskey(engine.feeds, feed_id)
        throw(ArgumentError("Feed not found: $feed_id"))
    end
    
    feed = engine.feeds[feed_id]
    
    @info "Updating feed" feed_id=feed_id feed_name=feed.name
    
    try
        # Fetch new data
        intel = fetch_intel(feed)
        
        # Process IOCs
        for ioc in intel
            add_ioc!(engine, ioc)
        end
        
        # Update feed metadata
        feed = ThreatFeed(
            feed.id,
            feed.name,
            feed.provider,
            feed.config,
            feed.enabled,
            now(),
            length(intel),
            feed.tags
        )
        engine.feeds[feed_id] = feed
        
        engine.stats["last_fetch"] = now()
        
        @info "Feed updated" feed_id=feed_id iocs_fetched=length(intel)
        
    catch e
        @error "Feed update failed" feed_id=feed_id error=e
        rethrow()
    end
end

"""
List all feeds.
"""
function list_feeds(engine::VortexEngine)::Vector{Dict{String, Any}}
    return [Dict{String, Any}(
        "id" => string(f.id),
        "name" => f.name,
        "provider" => f.provider,
        "enabled" => f.enabled,
        "last_fetch" => f.last_fetch,
        "ioc_count" => f.ioc_count
    ) for f in values(engine.feeds)]
end

# ══════════════════════════════════════════════════════════════════════════════
# IOC MANAGEMENT
# ══════════════════════════════════════════════════════════════════════════════

"""
Add IOC to engine.
"""
function add_ioc!(engine::VortexEngine, ioc::IOC)::UUID
    # Check for existing IOC with same value
    if haskey(engine.ioc_index, ioc.normalized_value)
        existing_ids = engine.ioc_index[ioc.normalized_value]
        
        # Update existing IOC's last_seen
        for id in existing_ids
            if haskey(engine.iocs, id)
                existing = engine.iocs[id]
                # Create updated IOC with new last_seen
                engine.iocs[id] = IOC(
                    existing.id,
                    existing.ioc_type,
                    existing.value,
                    existing.normalized_value,
                    existing.first_seen,
                    now(),  # Updated last_seen
                    existing.created_at,
                    existing.source,
                    existing.source_ref,
                    max(existing.confidence, ioc.confidence),
                    union(existing.tags, ioc.tags),
                    merge(existing.context, ioc.context),
                    existing.related_iocs,
                    union(existing.threat_actors, ioc.threat_actors),
                    union(existing.campaigns, ioc.campaigns),
                    existing.severity,
                    existing.risk_score
                )
                
                # Create sighting
                sighting = create_sighting(id; observed_by=ioc.source)
                push!(engine.sightings, sighting)
                
                return id
            end
        end
    end
    
    # Add new IOC
    engine.iocs[ioc.id] = ioc
    
    # Update index
    if !haskey(engine.ioc_index, ioc.normalized_value)
        engine.ioc_index[ioc.normalized_value] = UUID[]
    end
    push!(engine.ioc_index[ioc.normalized_value], ioc.id)
    
    engine.stats["total_iocs"] = length(engine.iocs)
    engine.stats["iocs_processed"] = get(engine.stats, "iocs_processed", 0) + 1
    
    # Check alert rules
    check_alert_rules!(engine, ioc)
    
    # Auto-enrich if enabled
    if engine.config.auto_enrich
        try
            enrich_ioc!(engine, ioc.id)
        catch e
            @debug "Auto-enrichment failed" ioc_id=ioc.id error=e
        end
    end
    
    return ioc.id
end

"""
Get IOC by ID.
"""
function get_ioc(engine::VortexEngine, ioc_id::UUID)::Union{IOC, Nothing}
    return get(engine.iocs, ioc_id, nothing)
end

"""
Remove IOC from engine.
"""
function remove_ioc!(engine::VortexEngine, ioc_id::UUID)::Bool
    if !haskey(engine.iocs, ioc_id)
        return false
    end
    
    ioc = engine.iocs[ioc_id]
    
    # Remove from index
    if haskey(engine.ioc_index, ioc.normalized_value)
        filter!(id -> id != ioc_id, engine.ioc_index[ioc.normalized_value])
    end
    
    # Remove IOC
    delete!(engine.iocs, ioc_id)
    
    # Remove from enrichment cache
    delete!(engine.enrichment_cache, ioc_id)
    
    engine.stats["total_iocs"] = length(engine.iocs)
    
    return true
end

# ══════════════════════════════════════════════════════════════════════════════
# SEARCH
# ══════════════════════════════════════════════════════════════════════════════

"""
Search for IOC by value.
"""
function search_ioc(engine::VortexEngine, value::String)::Vector{IOC}
    normalized = try
        detected_type = detect_ioc_type(value)
        if !isnothing(detected_type)
            normalize_ioc(detected_type, value)
        else
            lowercase(strip(value))
        end
    catch
        lowercase(strip(value))
    end
    
    results = IOC[]
    
    # Exact match
    if haskey(engine.ioc_index, normalized)
        for id in engine.ioc_index[normalized]
            if haskey(engine.iocs, id)
                push!(results, engine.iocs[id])
            end
        end
    end
    
    # Partial match if no exact match
    if isempty(results)
        for (key, ids) in engine.ioc_index
            if contains(key, normalized)
                for id in ids
                    if haskey(engine.iocs, id)
                        push!(results, engine.iocs[id])
                    end
                end
            end
        end
    end
    
    return results
end

"""
Search for multiple IOCs.
"""
function search_bulk(engine::VortexEngine, values::Vector{String})::Dict{String, Vector{IOC}}
    results = Dict{String, Vector{IOC}}()
    
    for value in values
        results[value] = search_ioc(engine, value)
    end
    
    return results
end

"""
Search by IOC type.
"""
function search_by_type(engine::VortexEngine, ioc_type::IOCType; limit::Int=100)::Vector{IOC}
    results = IOC[]
    
    for ioc in values(engine.iocs)
        if ioc.ioc_type == ioc_type
            push!(results, ioc)
            if length(results) >= limit
                break
            end
        end
    end
    
    return results
end

# ══════════════════════════════════════════════════════════════════════════════
# ALERT CHECKING
# ══════════════════════════════════════════════════════════════════════════════

"""
Check alert rules against new IOC.
"""
function check_alert_rules!(engine::VortexEngine, ioc::IOC)
    for rule in engine.alert_rules
        if matches_alert_rule(rule, ioc)
            alert = create_alert(rule, ioc)
            push!(engine.alerts, alert)
            engine.stats["alerts_generated"] = get(engine.stats, "alerts_generated", 0) + 1
            
            @info "Alert triggered" rule_name=rule.name ioc_value=ioc.value
        end
    end
end

"""
Check if IOC matches alert rule.
"""
function matches_alert_rule(rule::AlertRule, ioc::IOC)::Bool
    # Check type filter
    if !isempty(rule.ioc_types) && !(ioc.ioc_type in rule.ioc_types)
        return false
    end
    
    # Check tag filter
    if !isempty(rule.tags)
        if isempty(intersect(Set(ioc.tags), Set(rule.tags)))
            return false
        end
    end
    
    # Check confidence threshold
    if ioc.confidence < rule.min_confidence
        return false
    end
    
    # Check severity threshold
    if ioc.severity < rule.min_severity
        return false
    end
    
    return true
end

# ══════════════════════════════════════════════════════════════════════════════
# ENRICHMENT
# ══════════════════════════════════════════════════════════════════════════════

"""
Enrich IOC with additional context.
"""
function enrich_ioc!(engine::VortexEngine, ioc_id::UUID)
    if !haskey(engine.iocs, ioc_id)
        throw(ArgumentError("IOC not found: $ioc_id"))
    end
    
    ioc = engine.iocs[ioc_id]
    
    # Check cache
    if haskey(engine.enrichment_cache, ioc_id)
        cached = engine.enrichment_cache[ioc_id]
        # Check if cache is fresh (< 24 hours)
        if now() - cached.enriched_at < Hour(24)
            return cached
        end
    end
    
    # Perform enrichment based on IOC type
    enrichment = if ioc.ioc_type == IOC_IP
        enrich_ip(ioc.value, engine.config.enrichment_providers)
    elseif ioc.ioc_type == IOC_DOMAIN
        enrich_domain(ioc.value, engine.config.enrichment_providers)
    else
        nothing
    end
    
    if !isnothing(enrichment)
        engine.enrichment_cache[ioc_id] = enrichment
    end
    
    return enrichment
end

"""
Placeholder for IP enrichment.
"""
function enrich_ip(ip::String, providers::Vector{String})::EnrichmentData
    # Would call actual enrichment providers
    return EnrichmentData(
        uuid4(),
        now(),
        "internal",
        nothing, nothing, nothing, nothing, nothing, nothing,
        nothing, nothing, nothing, nothing,
        String[], String[], String[], String[],
        0.5,
        Dict{String, Float64}(),
        Dict{String, Any}()
    )
end

"""
Placeholder for domain enrichment.
"""
function enrich_domain(domain::String, providers::Vector{String})::EnrichmentData
    return EnrichmentData(
        uuid4(),
        now(),
        "internal",
        nothing, nothing, nothing, nothing, nothing, nothing,
        nothing, nothing, nothing, nothing,
        String[], String[], String[], String[],
        0.5,
        Dict{String, Float64}(),
        Dict{String, Any}()
    )
end
