"""
Threat scoring for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# THREAT SCORE
# ══════════════════════════════════════════════════════════════════════════════

"""
    ThreatScore

Comprehensive threat score for an IOC.
"""
struct ThreatScore
    ioc_id::UUID
    calculated_at::DateTime
    
    # Overall score
    score::Float64  # 0-100
    risk_level::String  # "critical", "high", "medium", "low", "info"
    
    # Component scores
    confidence_score::Float64
    recency_score::Float64
    source_score::Float64
    correlation_score::Float64
    severity_score::Float64
    
    # Factors
    positive_factors::Vector{String}
    negative_factors::Vector{String}
    
    # Explanation
    explanation::String
end

# ══════════════════════════════════════════════════════════════════════════════
# SCORING MODEL
# ══════════════════════════════════════════════════════════════════════════════

"""
    ScoringModel

Configuration for threat scoring.
"""
struct ScoringModel
    # Component weights (must sum to 1.0)
    confidence_weight::Float64
    recency_weight::Float64
    source_weight::Float64
    correlation_weight::Float64
    severity_weight::Float64
    
    # Thresholds
    critical_threshold::Float64  # >= this is critical
    high_threshold::Float64
    medium_threshold::Float64
    low_threshold::Float64
    
    # Decay settings
    decay_half_life_days::Int  # Score halves after this many days
    
    # Source reputation
    source_scores::Dict{String, Float64}
end

"""
Create default scoring model.
"""
function default_scoring_model()::ScoringModel
    return ScoringModel(
        0.25,  # confidence
        0.20,  # recency
        0.20,  # source
        0.15,  # correlation
        0.20,  # severity
        85.0,  # critical
        65.0,  # high
        40.0,  # medium
        20.0,  # low
        30,    # decay half-life
        Dict{String, Float64}(
            "abuse.ch" => 0.9,
            "alienvault" => 0.8,
            "virustotal" => 0.85,
            "misp" => 0.8,
            "spamhaus" => 0.9,
            "emergingthreats" => 0.75,
            "shodan" => 0.7,
            "manual" => 0.5,
            "custom" => 0.6
        )
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# SCORE CALCULATION
# ══════════════════════════════════════════════════════════════════════════════

"""
Calculate threat score for IOC.
"""
function calculate_threat_score(ioc::IOC;
                               model::ScoringModel=default_scoring_model(),
                               correlation_count::Int=0)::ThreatScore
    
    positive_factors = String[]
    negative_factors = String[]
    
    # Confidence score (0-100)
    confidence_score = ioc.confidence * 100
    if ioc.confidence >= 0.8
        push!(positive_factors, "High confidence ($(round(ioc.confidence * 100))%)")
    elseif ioc.confidence <= 0.3
        push!(negative_factors, "Low confidence ($(round(ioc.confidence * 100))%)")
    end
    
    # Recency score (0-100)
    days_since_seen = Dates.value(now() - ioc.last_seen) / 86400000
    recency_score = 100.0 * (0.5 ^ (days_since_seen / model.decay_half_life_days))
    
    if days_since_seen <= 1
        push!(positive_factors, "Seen within last 24 hours")
    elseif days_since_seen <= 7
        push!(positive_factors, "Seen within last week")
    elseif days_since_seen > 30
        push!(negative_factors, "Not seen in over 30 days")
    end
    
    # Source score (0-100)
    source_key = lowercase(ioc.source)
    # Find matching source key
    source_base_score = 0.5
    for (key, score) in model.source_scores
        if contains(source_key, key)
            source_base_score = max(source_base_score, score)
        end
    end
    source_score = source_base_score * 100
    
    if source_base_score >= 0.8
        push!(positive_factors, "High-reputation source: $(ioc.source)")
    elseif source_base_score <= 0.5
        push!(negative_factors, "Unknown/low-reputation source")
    end
    
    # Correlation score (0-100)
    correlation_score = min(100.0, correlation_count * 10.0)
    if correlation_count >= 5
        push!(positive_factors, "Correlated with $correlation_count other IOCs")
    elseif correlation_count == 0
        push!(negative_factors, "No correlations found")
    end
    
    # Severity score (0-100)
    severity_score = ioc.severity * 10
    if ioc.severity >= 8
        push!(positive_factors, "High severity rating")
    end
    
    # Calculate weighted total
    total_score = (
        model.confidence_weight * confidence_score +
        model.recency_weight * recency_score +
        model.source_weight * source_score +
        model.correlation_weight * correlation_score +
        model.severity_weight * severity_score
    )
    
    # Apply tag-based modifiers
    if "apt" in ioc.tags
        total_score *= 1.2
        push!(positive_factors, "Associated with APT activity")
    end
    if "c2" in ioc.tags || "command and control" in ioc.tags
        total_score *= 1.15
        push!(positive_factors, "Identified as C2 infrastructure")
    end
    if "ransomware" in ioc.tags
        total_score *= 1.2
        push!(positive_factors, "Associated with ransomware")
    end
    if "whitelist" in ioc.tags || "benign" in ioc.tags
        total_score *= 0.3
        push!(negative_factors, "May be whitelisted/benign")
    end
    
    # Clamp to 0-100
    total_score = clamp(total_score, 0.0, 100.0)
    
    # Determine risk level
    risk_level = if total_score >= model.critical_threshold
        "critical"
    elseif total_score >= model.high_threshold
        "high"
    elseif total_score >= model.medium_threshold
        "medium"
    elseif total_score >= model.low_threshold
        "low"
    else
        "info"
    end
    
    # Generate explanation
    explanation = generate_score_explanation(
        ioc, total_score, risk_level,
        positive_factors, negative_factors
    )
    
    return ThreatScore(
        ioc.id,
        now(),
        total_score,
        risk_level,
        confidence_score,
        recency_score,
        source_score,
        correlation_score,
        severity_score,
        positive_factors,
        negative_factors,
        explanation
    )
end

"""
Generate human-readable explanation.
"""
function generate_score_explanation(ioc::IOC,
                                   score::Float64,
                                   risk_level::String,
                                   positive::Vector{String},
                                   negative::Vector{String})::String
    
    lines = String[]
    
    push!(lines, "## Threat Score Analysis")
    push!(lines, "")
    push!(lines, "**IOC:** `$(ioc.value)` ($(ioc.ioc_type))")
    push!(lines, "**Risk Level:** $(uppercase(risk_level))")
    push!(lines, "**Score:** $(round(score, digits=1))/100")
    push!(lines, "")
    
    if !isempty(positive)
        push!(lines, "### Positive Factors")
        for factor in positive
            push!(lines, "- $factor")
        end
        push!(lines, "")
    end
    
    if !isempty(negative)
        push!(lines, "### Negative Factors")
        for factor in negative
            push!(lines, "- $factor")
        end
        push!(lines, "")
    end
    
    push!(lines, "### Recommendation")
    if risk_level == "critical"
        push!(lines, "**IMMEDIATE ACTION REQUIRED.** Block this IOC and investigate any connections.")
    elseif risk_level == "high"
        push!(lines, "High-risk indicator. Block and monitor for associated activity.")
    elseif risk_level == "medium"
        push!(lines, "Moderate risk. Add to watchlist and investigate if seen in environment.")
    elseif risk_level == "low"
        push!(lines, "Low risk indicator. Monitor for changes in threat landscape.")
    else
        push!(lines, "Informational indicator. No immediate action required.")
    end
    
    return join(lines, "\n")
end

"""
Score IOC using engine context.
"""
function score_ioc(engine::VortexEngine, ioc_id::UUID)::Union{ThreatScore, Nothing}
    ioc = get(engine.iocs, ioc_id, nothing)
    if isnothing(ioc)
        return nothing
    end
    
    # Get correlation count
    correlation_count = 0
    for (id, other) in engine.iocs
        if id != ioc_id
            # Check for common campaigns/actors
            if !isempty(intersect(ioc.campaigns, other.campaigns)) ||
               !isempty(intersect(ioc.threat_actors, other.threat_actors))
                correlation_count += 1
            end
        end
    end
    
    return calculate_threat_score(ioc; correlation_count=correlation_count)
end

"""
Score multiple IOCs.
"""
function score_bulk(engine::VortexEngine, ioc_ids::Vector{UUID})::Dict{UUID, ThreatScore}
    results = Dict{UUID, ThreatScore}()
    
    for id in ioc_ids
        score = score_ioc(engine, id)
        if !isnothing(score)
            results[id] = score
        end
    end
    
    return results
end

# ══════════════════════════════════════════════════════════════════════════════
# RISK LEVEL HELPERS
# ══════════════════════════════════════════════════════════════════════════════

"""
Get risk level from score.
"""
function get_risk_level(score::Float64;
                       model::ScoringModel=default_scoring_model())::String
    
    if score >= model.critical_threshold
        return "critical"
    elseif score >= model.high_threshold
        return "high"
    elseif score >= model.medium_threshold
        return "medium"
    elseif score >= model.low_threshold
        return "low"
    else
        return "info"
    end
end

"""
Get risk color for display.
"""
function risk_color(level::String)::String
    colors = Dict(
        "critical" => "#FF0000",
        "high" => "#FF6600",
        "medium" => "#FFCC00",
        "low" => "#00CC00",
        "info" => "#0066FF"
    )
    return get(colors, level, "#999999")
end

"""
Explain score components.
"""
function explain_score(score::ThreatScore)::Dict{String, Any}
    return Dict{String, Any}(
        "overall" => score.score,
        "risk_level" => score.risk_level,
        "components" => Dict{String, Float64}(
            "confidence" => score.confidence_score,
            "recency" => score.recency_score,
            "source" => score.source_score,
            "correlation" => score.correlation_score,
            "severity" => score.severity_score
        ),
        "positive_factors" => score.positive_factors,
        "negative_factors" => score.negative_factors,
        "explanation" => score.explanation
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# BATCH SCORING
# ══════════════════════════════════════════════════════════════════════════════

"""
Score all IOCs in engine.
"""
function score_all(engine::VortexEngine)::Vector{Tuple{IOC, ThreatScore}}
    results = Tuple{IOC, ThreatScore}[]
    
    for (id, ioc) in engine.iocs
        score = score_ioc(engine, id)
        if !isnothing(score)
            push!(results, (ioc, score))
        end
    end
    
    # Sort by score descending
    sort!(results, by=r -> r[2].score, rev=true)
    
    return results
end

"""
Get top threats by score.
"""
function top_threats(engine::VortexEngine; n::Int=10)::Vector{Tuple{IOC, ThreatScore}}
    all_scored = score_all(engine)
    return all_scored[1:min(n, length(all_scored))]
end

"""
Get IOCs by risk level.
"""
function get_by_risk_level(engine::VortexEngine, level::String)::Vector{IOC}
    scored = score_all(engine)
    return [ioc for (ioc, score) in scored if score.risk_level == level]
end
