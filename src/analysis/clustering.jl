"""
ML-based threat clustering for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# THREAT CLUSTER
# ══════════════════════════════════════════════════════════════════════════════

"""
    ThreatCluster

Group of related threats.
"""
struct ThreatCluster
    id::UUID
    created_at::DateTime
    
    # Cluster properties
    label::String
    description::String
    
    # Members
    member_ids::Vector{UUID}
    centroid::Vector{Float64}
    
    # Statistics
    size::Int
    avg_score::Float64
    dominant_type::IOCType
    dominant_category::ThreatCategory
    
    # Confidence
    cohesion::Float64  # How tightly grouped
    confidence::Float64
end

# ══════════════════════════════════════════════════════════════════════════════
# FEATURE EXTRACTION
# ══════════════════════════════════════════════════════════════════════════════

"""
Extract feature vector from IOC.
"""
function extract_features(ioc::IOC)::Vector{Float64}
    features = Float64[]
    
    # Type encoding (one-hot)
    type_vec = zeros(Float64, 15)
    type_idx = Int(ioc.ioc_type) + 1
    if type_idx <= 15
        type_vec[type_idx] = 1.0
    end
    append!(features, type_vec)
    
    # Confidence
    push!(features, ioc.confidence)
    
    # Severity
    push!(features, ioc.severity / 10.0)
    
    # Risk score
    push!(features, ioc.risk_score / 100.0)
    
    # Age (days, normalized)
    age_days = Dates.value(now() - ioc.first_seen) / 86400000
    push!(features, min(1.0, age_days / 365.0))
    
    # Activity (last seen recency)
    recency_days = Dates.value(now() - ioc.last_seen) / 86400000
    push!(features, exp(-recency_days / 30.0))  # Decay factor
    
    # Tag-based features
    tag_features = zeros(Float64, 10)
    tag_mapping = Dict(
        "malware" => 1, "botnet" => 2, "c2" => 3, "phishing" => 4,
        "ransomware" => 5, "apt" => 6, "exploit" => 7, "scanner" => 8,
        "spam" => 9, "cryptominer" => 10
    )
    for tag in ioc.tags
        tag_lower = lowercase(tag)
        for (key, idx) in tag_mapping
            if contains(tag_lower, key)
                tag_features[idx] = 1.0
            end
        end
    end
    append!(features, tag_features)
    
    # Source reputation (simplified)
    source_score = if contains(lowercase(ioc.source), "abuse")
        0.9
    elseif contains(lowercase(ioc.source), "virustotal")
        0.85
    elseif contains(lowercase(ioc.source), "otx") || contains(lowercase(ioc.source), "alienvault")
        0.8
    else
        0.5
    end
    push!(features, source_score)
    
    return features
end

"""
Calculate distance between feature vectors.
"""
function euclidean_distance(v1::Vector{Float64}, v2::Vector{Float64})::Float64
    @assert length(v1) == length(v2)
    return sqrt(sum((v1[i] - v2[i])^2 for i in 1:length(v1)))
end

"""
Calculate cosine similarity.
"""
function cosine_similarity(v1::Vector{Float64}, v2::Vector{Float64})::Float64
    dot_product = sum(v1[i] * v2[i] for i in 1:length(v1))
    norm1 = sqrt(sum(v1[i]^2 for i in 1:length(v1)))
    norm2 = sqrt(sum(v2[i]^2 for i in 1:length(v2)))
    
    if norm1 == 0 || norm2 == 0
        return 0.0
    end
    
    return dot_product / (norm1 * norm2)
end

# ══════════════════════════════════════════════════════════════════════════════
# K-MEANS CLUSTERING
# ══════════════════════════════════════════════════════════════════════════════

"""
K-means clustering of IOCs.
"""
function kmeans_cluster(iocs::Vector{IOC};
                       k::Int=5,
                       max_iterations::Int=100)::Vector{ThreatCluster}
    
    if isempty(iocs)
        return ThreatCluster[]
    end
    
    # Extract features
    features = [extract_features(ioc) for ioc in iocs]
    n = length(features)
    d = length(features[1])
    
    # Initialize centroids randomly
    indices = shuffle(1:n)[1:min(k, n)]
    centroids = [copy(features[i]) for i in indices]
    
    # Cluster assignments
    assignments = zeros(Int, n)
    
    for iter in 1:max_iterations
        # Assign points to nearest centroid
        new_assignments = zeros(Int, n)
        for i in 1:n
            min_dist = Inf
            for j in 1:length(centroids)
                dist = euclidean_distance(features[i], centroids[j])
                if dist < min_dist
                    min_dist = dist
                    new_assignments[i] = j
                end
            end
        end
        
        # Check convergence
        if new_assignments == assignments
            break
        end
        assignments = new_assignments
        
        # Update centroids
        for j in 1:length(centroids)
            cluster_points = [features[i] for i in 1:n if assignments[i] == j]
            if !isempty(cluster_points)
                centroids[j] = [mean([p[d] for p in cluster_points]) for d in 1:length(centroids[j])]
            end
        end
    end
    
    # Build cluster objects
    clusters = ThreatCluster[]
    
    for j in 1:length(centroids)
        member_indices = findall(==(j), assignments)
        if isempty(member_indices)
            continue
        end
        
        member_iocs = [iocs[i] for i in member_indices]
        member_ids = [ioc.id for ioc in member_iocs]
        
        # Calculate statistics
        avg_score = mean([ioc.risk_score for ioc in member_iocs])
        
        # Dominant type
        type_counts = Dict{IOCType, Int}()
        for ioc in member_iocs
            type_counts[ioc.ioc_type] = get(type_counts, ioc.ioc_type, 0) + 1
        end
        dominant_type = argmax(type_counts)
        
        # Determine category (simplified)
        dominant_category = THREAT_UNKNOWN
        tag_counts = Dict{String, Int}()
        for ioc in member_iocs
            for tag in ioc.tags
                tag_counts[lowercase(tag)] = get(tag_counts, lowercase(tag), 0) + 1
            end
        end
        if !isempty(tag_counts)
            top_tag = argmax(tag_counts)
            dominant_category = parse_category(top_tag)
        end
        
        # Calculate cohesion (average distance to centroid)
        cluster_features = [features[i] for i in member_indices]
        avg_dist = mean([euclidean_distance(f, centroids[j]) for f in cluster_features])
        cohesion = exp(-avg_dist)
        
        # Generate label
        label = "Cluster-$j: $(dominant_category) ($(length(member_iocs)) IOCs)"
        
        cluster = ThreatCluster(
            uuid4(),
            now(),
            label,
            "Cluster of $(length(member_iocs)) $(dominant_type) indicators",
            member_ids,
            centroids[j],
            length(member_iocs),
            avg_score,
            dominant_type,
            dominant_category,
            cohesion,
            cohesion * 0.8 + 0.2 * (length(member_iocs) / n)
        )
        
        push!(clusters, cluster)
    end
    
    return clusters
end

"""
Cluster IOCs in engine.
"""
function cluster_threats(engine::VortexEngine; k::Int=10)::Vector{ThreatCluster}
    iocs = collect(values(engine.iocs))
    return kmeans_cluster(iocs; k=min(k, length(iocs)))
end

# ══════════════════════════════════════════════════════════════════════════════
# THREAT CLASSIFICATION
# ══════════════════════════════════════════════════════════════════════════════

"""
Classify threat based on features.
"""
function classify_threat(ioc::IOC)::ThreatCategory
    # Rule-based classification
    
    tags_lower = [lowercase(t) for t in ioc.tags]
    
    # Check tags first
    if any(t -> contains(t, "ransomware"), tags_lower)
        return THREAT_RANSOMWARE
    elseif any(t -> contains(t, "apt") || contains(t, "nation-state"), tags_lower)
        return THREAT_APT
    elseif any(t -> contains(t, "c2") || contains(t, "command"), tags_lower)
        return THREAT_C2
    elseif any(t -> contains(t, "botnet"), tags_lower)
        return THREAT_BOTNET
    elseif any(t -> contains(t, "phishing"), tags_lower)
        return THREAT_PHISHING
    elseif any(t -> contains(t, "exploit") || contains(t, "cve"), tags_lower)
        return THREAT_EXPLOIT
    elseif any(t -> contains(t, "scanner") || contains(t, "scan"), tags_lower)
        return THREAT_SCANNER
    elseif any(t -> contains(t, "miner") || contains(t, "crypto"), tags_lower)
        return THREAT_CRYPTOMINER
    elseif any(t -> contains(t, "malware"), tags_lower)
        return THREAT_MALWARE
    elseif any(t -> contains(t, "spam"), tags_lower)
        return THREAT_SPAM
    end
    
    # Check IOC type
    if ioc.ioc_type == IOC_URL
        if any(t -> contains(t, "phish"), tags_lower)
            return THREAT_PHISHING
        end
        return THREAT_MALWARE
    elseif ioc.ioc_type in [IOC_HASH_MD5, IOC_HASH_SHA1, IOC_HASH_SHA256]
        return THREAT_MALWARE
    elseif ioc.ioc_type == IOC_CVE
        return THREAT_EXPLOIT
    end
    
    return THREAT_UNKNOWN
end

# ══════════════════════════════════════════════════════════════════════════════
# ANOMALY DETECTION
# ══════════════════════════════════════════════════════════════════════════════

"""
    AnomalyResult

Result of anomaly detection.
"""
struct AnomalyResult
    ioc_id::UUID
    anomaly_score::Float64  # Higher = more anomalous
    is_anomaly::Bool
    nearest_normal::Union{UUID, Nothing}
    explanation::String
end

"""
Detect anomalies using isolation forest approach.
"""
function anomaly_detection(iocs::Vector{IOC};
                          contamination::Float64=0.1)::Vector{AnomalyResult}
    
    if isempty(iocs)
        return AnomalyResult[]
    end
    
    # Extract features
    features = [extract_features(ioc) for ioc in iocs]
    n = length(features)
    
    # Calculate anomaly scores using average distance to k nearest neighbors
    k = min(10, n - 1)
    
    results = AnomalyResult[]
    
    for i in 1:n
        # Calculate distances to all other points
        distances = [(j, euclidean_distance(features[i], features[j])) 
                    for j in 1:n if j != i]
        sort!(distances, by=x -> x[2])
        
        # Average distance to k nearest
        avg_dist = if k > 0 && length(distances) >= k
            mean([d[2] for d in distances[1:k]])
        else
            mean([d[2] for d in distances])
        end
        
        # Normalize to 0-1 range (higher = more anomalous)
        anomaly_score = 1 - exp(-avg_dist)
        
        # Determine if anomaly based on contamination threshold
        threshold = quantile([1 - exp(-euclidean_distance(features[i], features[j])) 
                             for j in 1:n if j != i], 1 - contamination)
        is_anomaly = anomaly_score > threshold
        
        # Find nearest normal point
        nearest_normal = if !isempty(distances)
            iocs[distances[1][1]].id
        else
            nothing
        end
        
        # Generate explanation
        explanation = if is_anomaly
            "High anomaly score ($(@sprintf("%.2f", anomaly_score))). " *
            "This IOC has unusual characteristics compared to others."
        else
            "Normal anomaly score ($(@sprintf("%.2f", anomaly_score)))."
        end
        
        push!(results, AnomalyResult(
            iocs[i].id,
            anomaly_score,
            is_anomaly,
            nearest_normal,
            explanation
        ))
    end
    
    # Sort by anomaly score descending
    sort!(results, by=r -> r.anomaly_score, rev=true)
    
    return results
end

"""
Detect anomalies in engine.
"""
function detect_anomalies(engine::VortexEngine;
                         contamination::Float64=0.1)::Vector{AnomalyResult}
    
    iocs = collect(values(engine.iocs))
    return anomaly_detection(iocs; contamination=contamination)
end

# ══════════════════════════════════════════════════════════════════════════════
# ATTRIBUTION PREDICTION
# ══════════════════════════════════════════════════════════════════════════════

"""
    AttributionPrediction

Predicted threat actor attribution.
"""
struct AttributionPrediction
    ioc_id::UUID
    predictions::Vector{Tuple{String, Float64}}  # (actor, probability)
    confidence::Float64
    evidence::Vector{String}
end

"""
Predict threat actor attribution.
"""
function predict_attribution(ioc::IOC,
                            known_actors::Dict{String, Vector{IOC}})::AttributionPrediction
    
    predictions = Tuple{String, Float64}[]
    evidence = String[]
    
    ioc_features = extract_features(ioc)
    
    for (actor_name, actor_iocs) in known_actors
        if isempty(actor_iocs)
            continue
        end
        
        # Calculate similarity to actor's known IOCs
        actor_features = [extract_features(a) for a in actor_iocs]
        
        similarities = [cosine_similarity(ioc_features, af) for af in actor_features]
        avg_similarity = mean(similarities)
        max_similarity = maximum(similarities)
        
        # Check for common tags
        actor_tags = Set{String}()
        for a in actor_iocs
            union!(actor_tags, Set(lowercase.(a.tags)))
        end
        common_tags = intersect(Set(lowercase.(ioc.tags)), actor_tags)
        
        # Boost score for common tags
        tag_boost = min(0.3, length(common_tags) * 0.1)
        
        probability = (avg_similarity + max_similarity) / 2 + tag_boost
        
        if probability > 0.3
            push!(predictions, (actor_name, probability))
            if !isempty(common_tags)
                push!(evidence, "Common tags with $actor_name: $(join(common_tags, ", "))")
            end
        end
    end
    
    # Sort by probability
    sort!(predictions, by=p -> p[2], rev=true)
    
    # Calculate overall confidence
    confidence = if isempty(predictions)
        0.0
    elseif length(predictions) == 1
        predictions[1][2]
    else
        # Higher confidence if top prediction is significantly better
        predictions[1][2] - predictions[2][2] + predictions[1][2] * 0.5
    end
    
    return AttributionPrediction(
        ioc.id,
        predictions,
        min(1.0, confidence),
        evidence
    )
end
