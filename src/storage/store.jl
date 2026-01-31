"""
Intelligence storage and querying for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# STORAGE BACKENDS
# ══════════════════════════════════════════════════════════════════════════════

"""
Storage backend types.
"""
@enum StorageBackend begin
    STORAGE_MEMORY
    STORAGE_FILE
    STORAGE_SQLITE
    STORAGE_REDIS
end

"""
    StorageConfig

Configuration for intel storage.
"""
struct StorageConfig
    backend::StorageBackend
    path::String  # File path or connection string
    max_iocs::Int
    max_alerts::Int
    retention_days::Int
    auto_cleanup::Bool
    compress::Bool
end

"""
Default storage configuration.
"""
function default_storage_config()::StorageConfig
    return StorageConfig(
        STORAGE_MEMORY,
        "",
        1_000_000,
        100_000,
        90,
        true,
        false
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# INTEL STORE
# ══════════════════════════════════════════════════════════════════════════════

"""
    IntelStore

Main intelligence storage system.
"""
mutable struct IntelStore
    config::StorageConfig
    
    # In-memory storage
    iocs::Dict{UUID, IOC}
    alerts::Dict{UUID, Alert}
    threat_actors::Dict{UUID, ThreatActor}
    campaigns::Dict{UUID, Campaign}
    malware_families::Dict{UUID, MalwareFamily}
    
    # Indexes
    ioc_value_index::Dict{String, UUID}
    ioc_type_index::Dict{IOCType, Set{UUID}}
    ioc_tag_index::Dict{String, Set{UUID}}
    ioc_source_index::Dict{String, Set{UUID}}
    
    # Metadata
    created_at::DateTime
    last_modified::DateTime
    stats::Dict{String, Int}
end

"""
Create a new intel store.
"""
function create_intel_store(config::StorageConfig=default_storage_config())::IntelStore
    return IntelStore(
        config,
        Dict{UUID, IOC}(),
        Dict{UUID, Alert}(),
        Dict{UUID, ThreatActor}(),
        Dict{UUID, Campaign}(),
        Dict{UUID, MalwareFamily}(),
        Dict{String, UUID}(),
        Dict{IOCType, Set{UUID}}(),
        Dict{String, Set{UUID}}(),
        Dict{String, Set{UUID}}(),
        now(), now(),
        Dict{String, Int}(
            "total_iocs" => 0,
            "total_alerts" => 0,
            "total_actors" => 0,
            "total_campaigns" => 0
        )
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# IOC OPERATIONS
# ══════════════════════════════════════════════════════════════════════════════

"""
Store an IOC.
"""
function store_ioc!(store::IntelStore, ioc::IOC)::Bool
    # Check capacity
    if length(store.iocs) >= store.config.max_iocs
        if store.config.auto_cleanup
            cleanup_old_iocs!(store)
        else
            return false
        end
    end
    
    # Store IOC
    store.iocs[ioc.id] = ioc
    
    # Update indexes
    store.ioc_value_index[lowercase(ioc.value)] = ioc.id
    
    if !haskey(store.ioc_type_index, ioc.ioc_type)
        store.ioc_type_index[ioc.ioc_type] = Set{UUID}()
    end
    push!(store.ioc_type_index[ioc.ioc_type], ioc.id)
    
    for tag in ioc.tags
        tag_lower = lowercase(tag)
        if !haskey(store.ioc_tag_index, tag_lower)
            store.ioc_tag_index[tag_lower] = Set{UUID}()
        end
        push!(store.ioc_tag_index[tag_lower], ioc.id)
    end
    
    source_lower = lowercase(ioc.source)
    if !haskey(store.ioc_source_index, source_lower)
        store.ioc_source_index[source_lower] = Set{UUID}()
    end
    push!(store.ioc_source_index[source_lower], ioc.id)
    
    # Update metadata
    store.last_modified = now()
    store.stats["total_iocs"] = length(store.iocs)
    
    return true
end

"""
Store multiple IOCs.
"""
function store_iocs!(store::IntelStore, iocs::Vector{IOC})::Int
    stored = 0
    for ioc in iocs
        if store_ioc!(store, ioc)
            stored += 1
        end
    end
    return stored
end

"""
Retrieve IOC by ID.
"""
function get_ioc(store::IntelStore, id::UUID)::Union{IOC, Nothing}
    return get(store.iocs, id, nothing)
end

"""
Retrieve IOC by value.
"""
function get_ioc_by_value(store::IntelStore, value::String)::Union{IOC, Nothing}
    id = get(store.ioc_value_index, lowercase(value), nothing)
    id === nothing && return nothing
    return get(store.iocs, id, nothing)
end

"""
Delete IOC.
"""
function delete_ioc!(store::IntelStore, id::UUID)::Bool
    ioc = get(store.iocs, id, nothing)
    ioc === nothing && return false
    
    # Remove from indexes
    delete!(store.ioc_value_index, lowercase(ioc.value))
    
    if haskey(store.ioc_type_index, ioc.ioc_type)
        delete!(store.ioc_type_index[ioc.ioc_type], id)
    end
    
    for tag in ioc.tags
        if haskey(store.ioc_tag_index, lowercase(tag))
            delete!(store.ioc_tag_index[lowercase(tag)], id)
        end
    end
    
    if haskey(store.ioc_source_index, lowercase(ioc.source))
        delete!(store.ioc_source_index[lowercase(ioc.source)], id)
    end
    
    # Remove IOC
    delete!(store.iocs, id)
    store.last_modified = now()
    store.stats["total_iocs"] = length(store.iocs)
    
    return true
end

"""
Cleanup old IOCs.
"""
function cleanup_old_iocs!(store::IntelStore)::Int
    cutoff = now() - Day(store.config.retention_days)
    
    to_delete = UUID[]
    for (id, ioc) in store.iocs
        if ioc.last_seen < cutoff
            push!(to_delete, id)
        end
    end
    
    for id in to_delete
        delete_ioc!(store, id)
    end
    
    return length(to_delete)
end

# ══════════════════════════════════════════════════════════════════════════════
# QUERY INTERFACE
# ══════════════════════════════════════════════════════════════════════════════

"""
    Query

Query for retrieving IOCs.
"""
struct Query
    # Filters
    ioc_types::Vector{IOCType}
    tags::Vector{String}
    sources::Vector{String}
    
    # Value matching
    value_contains::String
    value_pattern::Union{Regex, Nothing}
    
    # Score filters
    min_risk_score::Float64
    max_risk_score::Float64
    min_confidence::Float64
    
    # Date filters
    first_seen_after::Union{DateTime, Nothing}
    first_seen_before::Union{DateTime, Nothing}
    last_seen_after::Union{DateTime, Nothing}
    
    # Pagination
    limit::Int
    offset::Int
    
    # Sorting
    sort_by::Symbol  # :risk_score, :confidence, :first_seen, :last_seen
    sort_desc::Bool
end

"""
Create a query.
"""
function create_query(;
                     ioc_types::Vector{IOCType}=IOCType[],
                     tags::Vector{String}=String[],
                     sources::Vector{String}=String[],
                     value_contains::String="",
                     value_pattern::Union{Regex, String, Nothing}=nothing,
                     min_risk_score::Float64=0.0,
                     max_risk_score::Float64=100.0,
                     min_confidence::Float64=0.0,
                     first_seen_after::Union{DateTime, Nothing}=nothing,
                     first_seen_before::Union{DateTime, Nothing}=nothing,
                     last_seen_after::Union{DateTime, Nothing}=nothing,
                     limit::Int=100,
                     offset::Int=0,
                     sort_by::Symbol=:risk_score,
                     sort_desc::Bool=true)::Query
    
    pattern = if value_pattern isa String
        Regex(value_pattern, "i")
    else
        value_pattern
    end
    
    return Query(
        ioc_types, tags, sources,
        value_contains, pattern,
        min_risk_score, max_risk_score, min_confidence,
        first_seen_after, first_seen_before, last_seen_after,
        limit, offset,
        sort_by, sort_desc
    )
end

"""
Execute query against store.
"""
function execute_query(store::IntelStore, query::Query)::Vector{IOC}
    results = IOC[]
    
    # Start with candidate set based on indexes
    candidates = if !isempty(query.ioc_types)
        # Use type index
        ids = Set{UUID}()
        for t in query.ioc_types
            if haskey(store.ioc_type_index, t)
                union!(ids, store.ioc_type_index[t])
            end
        end
        [get(store.iocs, id, nothing) for id in ids]
    elseif !isempty(query.tags)
        # Use tag index
        ids = Set{UUID}()
        for tag in query.tags
            if haskey(store.ioc_tag_index, lowercase(tag))
                union!(ids, store.ioc_tag_index[lowercase(tag)])
            end
        end
        [get(store.iocs, id, nothing) for id in ids]
    elseif !isempty(query.sources)
        # Use source index
        ids = Set{UUID}()
        for src in query.sources
            if haskey(store.ioc_source_index, lowercase(src))
                union!(ids, store.ioc_source_index[lowercase(src)])
            end
        end
        [get(store.iocs, id, nothing) for id in ids]
    else
        # Full scan
        collect(values(store.iocs))
    end
    
    # Filter candidates
    for ioc in candidates
        ioc === nothing && continue
        
        # Apply filters
        if !isempty(query.ioc_types) && !(ioc.ioc_type in query.ioc_types)
            continue
        end
        
        if ioc.risk_score < query.min_risk_score || ioc.risk_score > query.max_risk_score
            continue
        end
        
        if ioc.confidence < query.min_confidence
            continue
        end
        
        if !isempty(query.tags)
            has_tag = any(t -> lowercase(t) in lowercase.(ioc.tags), query.tags)
            if !has_tag
                continue
            end
        end
        
        if !isempty(query.sources)
            if !(lowercase(ioc.source) in lowercase.(query.sources))
                continue
            end
        end
        
        if !isempty(query.value_contains)
            if !contains(lowercase(ioc.value), lowercase(query.value_contains))
                continue
            end
        end
        
        if query.value_pattern !== nothing
            if !occursin(query.value_pattern, ioc.value)
                continue
            end
        end
        
        if query.first_seen_after !== nothing && ioc.first_seen < query.first_seen_after
            continue
        end
        
        if query.first_seen_before !== nothing && ioc.first_seen > query.first_seen_before
            continue
        end
        
        if query.last_seen_after !== nothing && ioc.last_seen < query.last_seen_after
            continue
        end
        
        push!(results, ioc)
    end
    
    # Sort
    sort_fn = if query.sort_by == :risk_score
        ioc -> ioc.risk_score
    elseif query.sort_by == :confidence
        ioc -> ioc.confidence
    elseif query.sort_by == :first_seen
        ioc -> ioc.first_seen
    elseif query.sort_by == :last_seen
        ioc -> ioc.last_seen
    else
        ioc -> ioc.risk_score
    end
    
    sort!(results, by=sort_fn, rev=query.sort_desc)
    
    # Pagination
    start_idx = query.offset + 1
    end_idx = min(start_idx + query.limit - 1, length(results))
    
    if start_idx > length(results)
        return IOC[]
    end
    
    return results[start_idx:end_idx]
end

# ══════════════════════════════════════════════════════════════════════════════
# PERSISTENCE
# ══════════════════════════════════════════════════════════════════════════════

"""
Save store to file.
"""
function save_store(store::IntelStore, filepath::String)::Bool
    try
        data = Dict(
            "version" => "1.0",
            "created_at" => string(store.created_at),
            "last_modified" => string(store.last_modified),
            "stats" => store.stats,
            "iocs" => [serialize_ioc(ioc) for ioc in values(store.iocs)],
            "alerts" => [serialize_alert(alert) for alert in values(store.alerts)]
        )
        
        open(filepath, "w") do f
            if store.config.compress
                # In production, use compression
                write(f, JSON3.write(data))
            else
                write(f, JSON3.write(data))
            end
        end
        
        return true
    catch e
        @warn "Failed to save store" filepath exception=e
        return false
    end
end

"""
Load store from file.
"""
function load_store(filepath::String;
                   config::StorageConfig=default_storage_config())::Union{IntelStore, Nothing}
    try
        content = read(filepath, String)
        data = JSON3.read(content)
        
        store = create_intel_store(config)
        
        # Load IOCs
        if haskey(data, :iocs)
            for ioc_data in data[:iocs]
                ioc = deserialize_ioc(ioc_data)
                ioc !== nothing && store_ioc!(store, ioc)
            end
        end
        
        # Load alerts
        if haskey(data, :alerts)
            for alert_data in data[:alerts]
                alert = deserialize_alert(alert_data)
                if alert !== nothing
                    store.alerts[alert.id] = alert
                end
            end
        end
        
        return store
    catch e
        @warn "Failed to load store" filepath exception=e
        return nothing
    end
end

"""
Serialize IOC to Dict.
"""
function serialize_ioc(ioc::IOC)::Dict
    return Dict(
        "id" => string(ioc.id),
        "ioc_type" => string(ioc.ioc_type),
        "value" => ioc.value,
        "first_seen" => string(ioc.first_seen),
        "last_seen" => string(ioc.last_seen),
        "source" => ioc.source,
        "confidence" => ioc.confidence,
        "tags" => ioc.tags,
        "related_iocs" => string.(ioc.related_iocs),
        "threat_actors" => ioc.threat_actors,
        "campaigns" => ioc.campaigns,
        "severity" => ioc.severity,
        "risk_score" => ioc.risk_score
    )
end

"""
Deserialize IOC from Dict.
"""
function deserialize_ioc(data)::Union{IOC, Nothing}
    try
        return IOC(
            UUID(data[:id]),
            parse(IOCType, string(data[:ioc_type])),
            data[:value],
            DateTime(data[:first_seen]),
            DateTime(data[:last_seen]),
            data[:source],
            data[:confidence],
            Vector{String}(data[:tags]),
            [UUID(id) for id in data[:related_iocs]],
            Vector{String}(data[:threat_actors]),
            Vector{String}(data[:campaigns]),
            data[:severity],
            data[:risk_score]
        )
    catch e
        @warn "Failed to deserialize IOC" exception=e
        return nothing
    end
end

"""
Serialize Alert to Dict.
"""
function serialize_alert(alert::Alert)::Dict
    return Dict(
        "id" => string(alert.id),
        "created_at" => string(alert.created_at),
        "rule_id" => string(alert.rule_id),
        "rule_name" => alert.rule_name,
        "alert_type" => string(alert.alert_type),
        "severity" => string(alert.severity),
        "status" => string(alert.status),
        "title" => alert.title,
        "description" => alert.description,
        "ioc_ids" => string.(alert.ioc_ids),
        "ioc_values" => alert.ioc_values,
        "risk_score" => alert.risk_score,
        "tags" => alert.tags
    )
end

"""
Deserialize Alert from Dict.
"""
function deserialize_alert(data)::Union{Alert, Nothing}
    try
        return Alert(
            UUID(data[:id]),
            DateTime(data[:created_at]),
            UUID(data[:rule_id]),
            data[:rule_name],
            parse(AlertType, string(data[:alert_type])),
            parse(AlertSeverity, string(data[:severity])),
            parse(AlertStatus, string(data[:status])),
            data[:title],
            data[:description],
            [UUID(id) for id in data[:ioc_ids]],
            Vector{String}(data[:ioc_values]),
            get(data, :source, ""),
            data[:risk_score],
            get(data, :confidence, 0.0),
            Vector{String}(data[:tags]),
            false, false,
            nothing, "", "",
            nothing, ""
        )
    catch e
        @warn "Failed to deserialize Alert" exception=e
        return nothing
    end
end

# ══════════════════════════════════════════════════════════════════════════════
# STATISTICS
# ══════════════════════════════════════════════════════════════════════════════

"""
Get store statistics.
"""
function store_stats(store::IntelStore)::Dict{String, Any}
    # Type distribution
    type_dist = Dict{IOCType, Int}()
    for ioc in values(store.iocs)
        type_dist[ioc.ioc_type] = get(type_dist, ioc.ioc_type, 0) + 1
    end
    
    # Risk distribution
    risk_dist = Dict{String, Int}(
        "critical" => 0, "high" => 0, "medium" => 0, "low" => 0, "info" => 0
    )
    for ioc in values(store.iocs)
        level = if ioc.risk_score >= 85
            "critical"
        elseif ioc.risk_score >= 65
            "high"
        elseif ioc.risk_score >= 40
            "medium"
        elseif ioc.risk_score >= 20
            "low"
        else
            "info"
        end
        risk_dist[level] += 1
    end
    
    # Alert stats
    alert_by_severity = Dict{AlertSeverity, Int}()
    alert_by_status = Dict{AlertStatus, Int}()
    for alert in values(store.alerts)
        alert_by_severity[alert.severity] = get(alert_by_severity, alert.severity, 0) + 1
        alert_by_status[alert.status] = get(alert_by_status, alert.status, 0) + 1
    end
    
    return Dict{String, Any}(
        "total_iocs" => length(store.iocs),
        "total_alerts" => length(store.alerts),
        "total_actors" => length(store.threat_actors),
        "total_campaigns" => length(store.campaigns),
        "type_distribution" => type_dist,
        "risk_distribution" => risk_dist,
        "alert_by_severity" => alert_by_severity,
        "alert_by_status" => alert_by_status,
        "created_at" => store.created_at,
        "last_modified" => store.last_modified
    )
end
