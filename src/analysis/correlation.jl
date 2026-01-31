"""
IOC correlation for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# CORRELATION RESULT
# ══════════════════════════════════════════════════════════════════════════════

"""
    CorrelationResult

Result of IOC correlation analysis.
"""
struct CorrelationResult
    id::UUID
    created_at::DateTime
    
    # Source IOC
    source_ioc::IOC
    
    # Related IOCs
    related_iocs::Vector{IOC}
    
    # Correlation details
    correlation_type::String  # "infrastructure", "campaign", "malware", "actor"
    correlation_score::Float64  # 0.0 - 1.0
    
    # Evidence
    evidence::Vector{Dict{String, Any}}
    
    # Graph connections
    connections::Vector{Tuple{UUID, UUID, String}}  # (from, to, relationship)
end

# ══════════════════════════════════════════════════════════════════════════════
# CORRELATION RULES
# ══════════════════════════════════════════════════════════════════════════════

"""
    CorrelationRule

Rule for identifying IOC relationships.
"""
struct CorrelationRule
    id::UUID
    name::String
    description::String
    
    # Matching criteria
    source_types::Vector{IOCType}
    target_types::Vector{IOCType}
    
    # Rule function
    matcher::Function  # (source::IOC, target::IOC) -> Float64
    
    # Thresholds
    min_score::Float64
    
    # Metadata
    enabled::Bool
    tags::Vector{String}
end

"""
Create correlation rule.
"""
function create_correlation_rule(name::String,
                                matcher::Function;
                                source_types::Vector{IOCType}=IOCType[],
                                target_types::Vector{IOCType}=IOCType[],
                                min_score::Float64=0.5,
                                description::String="")::CorrelationRule
    
    return CorrelationRule(
        uuid4(),
        name,
        description,
        source_types,
        target_types,
        matcher,
        min_score,
        true,
        String[]
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# BUILT-IN CORRELATION RULES
# ══════════════════════════════════════════════════════════════════════════════

"""
Same source correlation rule.
"""
function same_source_rule()::CorrelationRule
    matcher = (source::IOC, target::IOC) -> begin
        if source.source == target.source
            return 0.3  # Weak correlation
        end
        return 0.0
    end
    
    return create_correlation_rule("Same Source", matcher;
        description="IOCs from the same intelligence source",
        min_score=0.3
    )
end

"""
Same campaign correlation rule.
"""
function same_campaign_rule()::CorrelationRule
    matcher = (source::IOC, target::IOC) -> begin
        common_campaigns = intersect(Set(source.campaigns), Set(target.campaigns))
        if !isempty(common_campaigns)
            return min(1.0, 0.5 + 0.1 * length(common_campaigns))
        end
        return 0.0
    end
    
    return create_correlation_rule("Same Campaign", matcher;
        description="IOCs associated with the same campaign",
        min_score=0.5
    )
end

"""
Same threat actor correlation rule.
"""
function same_actor_rule()::CorrelationRule
    matcher = (source::IOC, target::IOC) -> begin
        common_actors = intersect(Set(source.threat_actors), Set(target.threat_actors))
        if !isempty(common_actors)
            return min(1.0, 0.6 + 0.1 * length(common_actors))
        end
        return 0.0
    end
    
    return create_correlation_rule("Same Threat Actor", matcher;
        description="IOCs associated with the same threat actor",
        min_score=0.6
    )
end

"""
Same subnet correlation rule (for IPs).
"""
function same_subnet_rule()::CorrelationRule
    matcher = (source::IOC, target::IOC) -> begin
        if source.ioc_type != IOC_IP || target.ioc_type != IOC_IP
            return 0.0
        end
        
        # Check if IPs are in same /24 subnet
        source_parts = split(source.normalized_value, '.')
        target_parts = split(target.normalized_value, '.')
        
        if length(source_parts) != 4 || length(target_parts) != 4
            return 0.0
        end
        
        # Same /24
        if source_parts[1:3] == target_parts[1:3]
            return 0.7
        end
        
        # Same /16
        if source_parts[1:2] == target_parts[1:2]
            return 0.3
        end
        
        return 0.0
    end
    
    return create_correlation_rule("Same Subnet", matcher;
        source_types=[IOC_IP],
        target_types=[IOC_IP],
        description="IP addresses in the same network subnet",
        min_score=0.3
    )
end

"""
Same domain TLD correlation rule.
"""
function same_tld_rule()::CorrelationRule
    matcher = (source::IOC, target::IOC) -> begin
        if source.ioc_type != IOC_DOMAIN || target.ioc_type != IOC_DOMAIN
            return 0.0
        end
        
        source_parts = split(source.normalized_value, '.')
        target_parts = split(target.normalized_value, '.')
        
        # Same registrable domain (simplified)
        if length(source_parts) >= 2 && length(target_parts) >= 2
            source_base = join(source_parts[end-1:end], '.')
            target_base = join(target_parts[end-1:end], '.')
            
            if source_base == target_base
                return 0.6
            end
        end
        
        return 0.0
    end
    
    return create_correlation_rule("Same Domain", matcher;
        source_types=[IOC_DOMAIN],
        target_types=[IOC_DOMAIN],
        description="Domains with the same registrable domain",
        min_score=0.5
    )
end

"""
Tag overlap correlation rule.
"""
function tag_overlap_rule()::CorrelationRule
    matcher = (source::IOC, target::IOC) -> begin
        common_tags = intersect(Set(source.tags), Set(target.tags))
        
        # Filter out generic tags
        generic = Set(["malware", "c2", "suspicious", "indicator"])
        common_tags = setdiff(common_tags, generic)
        
        if !isempty(common_tags)
            return min(1.0, 0.2 * length(common_tags))
        end
        return 0.0
    end
    
    return create_correlation_rule("Tag Overlap", matcher;
        description="IOCs with overlapping tags",
        min_score=0.2
    )
end

"""
Temporal proximity correlation rule.
"""
function temporal_proximity_rule()::CorrelationRule
    matcher = (source::IOC, target::IOC) -> begin
        time_diff = abs(Dates.value(source.first_seen - target.first_seen))
        
        # Within 1 hour
        if time_diff <= 3600000  # milliseconds
            return 0.5
        # Within 24 hours
        elseif time_diff <= 86400000
            return 0.3
        # Within 7 days
        elseif time_diff <= 604800000
            return 0.1
        end
        
        return 0.0
    end
    
    return create_correlation_rule("Temporal Proximity", matcher;
        description="IOCs seen within similar timeframes",
        min_score=0.1
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# CORRELATION ENGINE
# ══════════════════════════════════════════════════════════════════════════════

"""
Default correlation rules.
"""
function default_correlation_rules()::Vector{CorrelationRule}
    return [
        same_source_rule(),
        same_campaign_rule(),
        same_actor_rule(),
        same_subnet_rule(),
        same_tld_rule(),
        tag_overlap_rule(),
        temporal_proximity_rule()
    ]
end

"""
Correlate IOCs using rules.
"""
function correlate_iocs(source::IOC,
                       candidates::Vector{IOC},
                       rules::Vector{CorrelationRule}=default_correlation_rules())::CorrelationResult
    
    related = IOC[]
    evidence = Dict{String, Any}[]
    connections = Tuple{UUID, UUID, String}[]
    max_score = 0.0
    correlation_type = "unknown"
    
    for candidate in candidates
        # Skip self
        candidate.id == source.id && continue
        
        total_score = 0.0
        matches = Dict{String, Any}[]
        
        for rule in rules
            !rule.enabled && continue
            
            # Check type filters
            if !isempty(rule.source_types) && !(source.ioc_type in rule.source_types)
                continue
            end
            if !isempty(rule.target_types) && !(candidate.ioc_type in rule.target_types)
                continue
            end
            
            # Apply rule
            score = rule.matcher(source, candidate)
            
            if score >= rule.min_score
                total_score += score
                push!(matches, Dict{String, Any}(
                    "rule" => rule.name,
                    "score" => score
                ))
            end
        end
        
        if total_score > 0
            push!(related, candidate)
            push!(evidence, Dict{String, Any}(
                "ioc_id" => candidate.id,
                "total_score" => total_score,
                "matches" => matches
            ))
            push!(connections, (source.id, candidate.id, "related"))
            
            if total_score > max_score
                max_score = total_score
                # Determine correlation type from strongest match
                if !isempty(matches)
                    correlation_type = matches[1]["rule"]
                end
            end
        end
    end
    
    # Sort related by score
    sort!(evidence, by=e -> e["total_score"], rev=true)
    
    # Reorder related to match evidence
    related_sorted = IOC[]
    for ev in evidence
        idx = findfirst(i -> i.id == ev["ioc_id"], related)
        !isnothing(idx) && push!(related_sorted, related[idx])
    end
    
    return CorrelationResult(
        uuid4(),
        now(),
        source,
        related_sorted,
        correlation_type,
        min(1.0, max_score),
        evidence,
        connections
    )
end

"""
Find related IOCs in engine.
"""
function find_related(engine::VortexEngine,
                     ioc::IOC;
                     max_results::Int=100)::CorrelationResult
    
    candidates = collect(values(engine.iocs))
    
    # Limit candidates for performance
    if length(candidates) > 10000
        # Prioritize by recency and confidence
        sort!(candidates, by=c -> (c.last_seen, c.confidence), rev=true)
        candidates = candidates[1:10000]
    end
    
    return correlate_iocs(ioc, candidates)
end

# ══════════════════════════════════════════════════════════════════════════════
# GRAPH BUILDING
# ══════════════════════════════════════════════════════════════════════════════

"""
    IOCGraph

Graph representation of IOC relationships.
"""
struct IOCGraph
    nodes::Dict{UUID, IOC}
    edges::Vector{Tuple{UUID, UUID, String, Float64}}  # (from, to, type, weight)
end

"""
Build relationship graph from correlation results.
"""
function build_graph(results::Vector{CorrelationResult})::IOCGraph
    nodes = Dict{UUID, IOC}()
    edges = Tuple{UUID, UUID, String, Float64}[]
    
    for result in results
        # Add source node
        nodes[result.source_ioc.id] = result.source_ioc
        
        # Add related nodes and edges
        for (i, related) in enumerate(result.related_iocs)
            nodes[related.id] = related
            
            # Get score from evidence
            score = if i <= length(result.evidence)
                result.evidence[i]["total_score"]
            else
                0.5
            end
            
            push!(edges, (result.source_ioc.id, related.id, result.correlation_type, score))
        end
    end
    
    return IOCGraph(nodes, edges)
end

"""
Find connected components in graph.
"""
function find_components(graph::IOCGraph)::Vector{Set{UUID}}
    visited = Set{UUID}()
    components = Vector{Set{UUID}}[]
    
    function dfs(node_id::UUID, component::Set{UUID})
        node_id in visited && return
        push!(visited, node_id)
        push!(component, node_id)
        
        # Find neighbors
        for (from, to, _, _) in graph.edges
            if from == node_id && !(to in visited)
                dfs(to, component)
            elseif to == node_id && !(from in visited)
                dfs(from, component)
            end
        end
    end
    
    for node_id in keys(graph.nodes)
        if !(node_id in visited)
            component = Set{UUID}()
            dfs(node_id, component)
            push!(components, component)
        end
    end
    
    return components
end

"""
Calculate graph centrality scores.
"""
function calculate_centrality(graph::IOCGraph)::Dict{UUID, Float64}
    centrality = Dict{UUID, Float64}()
    
    # Degree centrality (normalized)
    max_degree = max(1, length(graph.nodes) - 1)
    
    for node_id in keys(graph.nodes)
        degree = 0
        for (from, to, _, _) in graph.edges
            if from == node_id || to == node_id
                degree += 1
            end
        end
        centrality[node_id] = degree / max_degree
    end
    
    return centrality
end
