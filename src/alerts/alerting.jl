"""
Alert rules and alerting system for Vortex.
"""

# ══════════════════════════════════════════════════════════════════════════════
# ALERT TYPES
# ══════════════════════════════════════════════════════════════════════════════

"""
Alert severity levels.
"""
@enum AlertSeverity begin
    ALERT_INFO = 1
    ALERT_LOW = 2
    ALERT_MEDIUM = 3
    ALERT_HIGH = 4
    ALERT_CRITICAL = 5
end

"""
Alert status.
"""
@enum AlertStatus begin
    STATUS_NEW
    STATUS_ACKNOWLEDGED
    STATUS_INVESTIGATING
    STATUS_RESOLVED
    STATUS_FALSE_POSITIVE
    STATUS_ESCALATED
end

"""
Alert type categories.
"""
@enum AlertType begin
    ALERT_IOC_MATCH
    ALERT_THRESHOLD
    ALERT_CORRELATION
    ALERT_ANOMALY
    ALERT_HUNT_MATCH
    ALERT_FEED_UPDATE
    ALERT_HIGH_RISK
    ALERT_APT_ACTIVITY
    ALERT_CUSTOM
end

# ══════════════════════════════════════════════════════════════════════════════
# ALERT RULE
# ══════════════════════════════════════════════════════════════════════════════

"""
    AlertRule

Rule that triggers alerts.
"""
struct AlertRule
    id::UUID
    created_at::DateTime
    
    # Rule definition
    name::String
    description::String
    enabled::Bool
    
    # Alert properties
    alert_type::AlertType
    severity::AlertSeverity
    
    # Conditions
    ioc_types::Vector{IOCType}
    categories::Vector{ThreatCategory}
    tags::Vector{String}
    sources::Vector{String}
    
    # Thresholds
    min_risk_score::Float64
    min_confidence::Float64
    
    # Pattern matching
    value_pattern::Union{Regex, Nothing}
    
    # Rate limiting
    cooldown_minutes::Int  # Don't re-alert for same IOC within this period
    max_alerts_per_hour::Int
    
    # Actions
    notify_email::Vector{String}
    notify_webhook::Vector{String}
    auto_block::Bool
end

"""
Create an alert rule.
"""
function create_alert_rule(;
                          name::String,
                          description::String="",
                          alert_type::AlertType=ALERT_IOC_MATCH,
                          severity::AlertSeverity=ALERT_MEDIUM,
                          ioc_types::Vector{IOCType}=IOCType[],
                          categories::Vector{ThreatCategory}=ThreatCategory[],
                          tags::Vector{String}=String[],
                          sources::Vector{String}=String[],
                          min_risk_score::Float64=0.0,
                          min_confidence::Float64=0.0,
                          value_pattern::Union{Regex, String, Nothing}=nothing,
                          cooldown_minutes::Int=60,
                          max_alerts_per_hour::Int=100,
                          notify_email::Vector{String}=String[],
                          notify_webhook::Vector{String}=String[],
                          auto_block::Bool=false)::AlertRule
    
    pattern = if value_pattern isa String
        Regex(value_pattern, "i")
    else
        value_pattern
    end
    
    return AlertRule(
        uuid4(), now(),
        name, description, true,
        alert_type, severity,
        ioc_types, categories, tags, sources,
        min_risk_score, min_confidence,
        pattern,
        cooldown_minutes, max_alerts_per_hour,
        notify_email, notify_webhook, auto_block
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# ALERT
# ══════════════════════════════════════════════════════════════════════════════

"""
    Alert

Generated alert.
"""
mutable struct Alert
    id::UUID
    created_at::DateTime
    
    # Alert metadata
    rule_id::UUID
    rule_name::String
    alert_type::AlertType
    severity::AlertSeverity
    status::AlertStatus
    
    # Content
    title::String
    description::String
    
    # Related data
    ioc_ids::Vector{UUID}
    ioc_values::Vector{String}
    
    # Context
    source::String
    risk_score::Float64
    confidence::Float64
    tags::Vector{String}
    
    # Actions taken
    notified::Bool
    blocked::Bool
    
    # Resolution
    resolved_at::Union{DateTime, Nothing}
    resolved_by::String
    resolution_notes::String
    
    # History
    acknowledged_at::Union{DateTime, Nothing}
    acknowledged_by::String
end

"""
Create an alert.
"""
function create_alert(rule::AlertRule,
                     iocs::Vector{IOC};
                     title::String="",
                     description::String="")::Alert
    
    title_text = if isempty(title)
        "$(rule.name): $(length(iocs)) IOC(s) matched"
    else
        title
    end
    
    desc_text = if isempty(description)
        "Alert triggered by rule '$(rule.name)'\n" *
        "IOCs: $(join([ioc.value for ioc in iocs], ", "))"
    else
        description
    end
    
    avg_risk = if isempty(iocs)
        0.0
    else
        mean([ioc.risk_score for ioc in iocs])
    end
    
    avg_confidence = if isempty(iocs)
        0.0
    else
        mean([ioc.confidence for ioc in iocs])
    end
    
    all_tags = Set{String}()
    for ioc in iocs
        union!(all_tags, Set(ioc.tags))
    end
    
    return Alert(
        uuid4(), now(),
        rule.id, rule.name, rule.alert_type, rule.severity, STATUS_NEW,
        title_text, desc_text,
        [ioc.id for ioc in iocs],
        [ioc.value for ioc in iocs],
        isempty(iocs) ? "" : iocs[1].source,
        avg_risk, avg_confidence,
        collect(all_tags),
        false, false,
        nothing, "", "",
        nothing, ""
    )
end

# ══════════════════════════════════════════════════════════════════════════════
# ALERT MATCHING
# ══════════════════════════════════════════════════════════════════════════════

"""
Check if IOC matches alert rule.
"""
function matches_rule(ioc::IOC, rule::AlertRule)::Bool
    # Check IOC type
    if !isempty(rule.ioc_types) && !(ioc.ioc_type in rule.ioc_types)
        return false
    end
    
    # Check risk score
    if ioc.risk_score < rule.min_risk_score
        return false
    end
    
    # Check confidence
    if ioc.confidence < rule.min_confidence
        return false
    end
    
    # Check tags
    if !isempty(rule.tags)
        has_tag = any(t -> lowercase(t) in lowercase.(ioc.tags), rule.tags)
        if !has_tag
            return false
        end
    end
    
    # Check sources
    if !isempty(rule.sources)
        if !(lowercase(ioc.source) in lowercase.(rule.sources))
            return false
        end
    end
    
    # Check value pattern
    if rule.value_pattern !== nothing
        if !occursin(rule.value_pattern, ioc.value)
            return false
        end
    end
    
    return true
end

"""
Process IOC against all rules and generate alerts.
"""
function process_ioc_alerts(ioc::IOC, 
                           rules::Vector{AlertRule},
                           recent_alerts::Vector{Alert})::Vector{Alert}
    
    alerts = Alert[]
    
    for rule in rules
        if !rule.enabled
            continue
        end
        
        if !matches_rule(ioc, rule)
            continue
        end
        
        # Check cooldown
        recent_for_rule = filter(a -> a.rule_id == rule.id && 
                                     (now() - a.created_at) < Minute(rule.cooldown_minutes) &&
                                     ioc.value in a.ioc_values,
                                recent_alerts)
        if !isempty(recent_for_rule)
            continue
        end
        
        # Check rate limit
        hourly_for_rule = filter(a -> a.rule_id == rule.id &&
                                     (now() - a.created_at) < Hour(1),
                                recent_alerts)
        if length(hourly_for_rule) >= rule.max_alerts_per_hour
            continue
        end
        
        # Create alert
        alert = create_alert(rule, [ioc])
        push!(alerts, alert)
    end
    
    return alerts
end

# ══════════════════════════════════════════════════════════════════════════════
# PREDEFINED RULES
# ══════════════════════════════════════════════════════════════════════════════

"""
Rule for critical risk IOCs.
"""
function rule_critical_risk()::AlertRule
    return create_alert_rule(
        name="Critical Risk IOC",
        description="Alert on IOCs with critical risk score",
        alert_type=ALERT_HIGH_RISK,
        severity=ALERT_CRITICAL,
        min_risk_score=85.0
    )
end

"""
Rule for high risk IOCs.
"""
function rule_high_risk()::AlertRule
    return create_alert_rule(
        name="High Risk IOC",
        description="Alert on IOCs with high risk score",
        alert_type=ALERT_HIGH_RISK,
        severity=ALERT_HIGH,
        min_risk_score=65.0
    )
end

"""
Rule for ransomware indicators.
"""
function rule_ransomware()::AlertRule
    return create_alert_rule(
        name="Ransomware Indicator",
        description="Alert on ransomware-related IOCs",
        alert_type=ALERT_IOC_MATCH,
        severity=ALERT_CRITICAL,
        tags=["ransomware", "ransom", "lockbit", "revil", "conti", "blackcat"],
        min_risk_score=50.0
    )
end

"""
Rule for C2 infrastructure.
"""
function rule_c2()::AlertRule
    return create_alert_rule(
        name="C2 Infrastructure",
        description="Alert on command and control infrastructure",
        alert_type=ALERT_IOC_MATCH,
        severity=ALERT_HIGH,
        tags=["c2", "command-and-control", "beacon", "callback"],
        min_risk_score=40.0
    )
end

"""
Rule for APT indicators.
"""
function rule_apt()::AlertRule
    return create_alert_rule(
        name="APT Activity",
        description="Alert on advanced persistent threat indicators",
        alert_type=ALERT_APT_ACTIVITY,
        severity=ALERT_CRITICAL,
        tags=["apt", "nation-state", "espionage", "targeted"],
        min_risk_score=60.0
    )
end

"""
Rule for phishing URLs.
"""
function rule_phishing()::AlertRule
    return create_alert_rule(
        name="Phishing Detected",
        description="Alert on phishing URLs and domains",
        alert_type=ALERT_IOC_MATCH,
        severity=ALERT_HIGH,
        ioc_types=[IOC_URL, IOC_DOMAIN],
        tags=["phishing", "credential-theft", "fake"],
        min_risk_score=40.0
    )
end

"""
Get all default alert rules.
"""
function default_alert_rules()::Vector{AlertRule}
    return [
        rule_critical_risk(),
        rule_high_risk(),
        rule_ransomware(),
        rule_c2(),
        rule_apt(),
        rule_phishing()
    ]
end

# ══════════════════════════════════════════════════════════════════════════════
# ALERT MANAGEMENT
# ══════════════════════════════════════════════════════════════════════════════

"""
Acknowledge an alert.
"""
function acknowledge_alert!(alert::Alert; by::String="")
    alert.status = STATUS_ACKNOWLEDGED
    alert.acknowledged_at = now()
    alert.acknowledged_by = by
    return alert
end

"""
Start investigating an alert.
"""
function investigate_alert!(alert::Alert; by::String="")
    alert.status = STATUS_INVESTIGATING
    return alert
end

"""
Resolve an alert.
"""
function resolve_alert!(alert::Alert; 
                       by::String="",
                       notes::String="",
                       false_positive::Bool=false)
    alert.status = false_positive ? STATUS_FALSE_POSITIVE : STATUS_RESOLVED
    alert.resolved_at = now()
    alert.resolved_by = by
    alert.resolution_notes = notes
    return alert
end

"""
Escalate an alert.
"""
function escalate_alert!(alert::Alert)
    alert.status = STATUS_ESCALATED
    # Increase severity if not already critical
    if alert.severity != ALERT_CRITICAL
        alert.severity = AlertSeverity(Int(alert.severity) + 1)
    end
    return alert
end

# ══════════════════════════════════════════════════════════════════════════════
# ALERT NOTIFICATIONS
# ══════════════════════════════════════════════════════════════════════════════

"""
Send alert notification via webhook.
"""
function notify_webhook(alert::Alert, webhook_url::String)::Bool
    try
        payload = Dict(
            "alert_id" => string(alert.id),
            "rule_name" => alert.rule_name,
            "severity" => string(alert.severity),
            "title" => alert.title,
            "description" => alert.description,
            "ioc_values" => alert.ioc_values,
            "risk_score" => alert.risk_score,
            "created_at" => string(alert.created_at),
            "tags" => alert.tags
        )
        
        response = HTTP.post(
            webhook_url,
            ["Content-Type" => "application/json"],
            JSON3.write(payload)
        )
        
        alert.notified = response.status == 200
        return alert.notified
    catch e
        @warn "Webhook notification failed" webhook_url exception=e
        return false
    end
end

"""
Format alert as Slack message.
"""
function format_slack_alert(alert::Alert)::Dict
    color = if alert.severity == ALERT_CRITICAL
        "#FF0000"
    elseif alert.severity == ALERT_HIGH
        "#FF6600"
    elseif alert.severity == ALERT_MEDIUM
        "#FFCC00"
    elseif alert.severity == ALERT_LOW
        "#00CC00"
    else
        "#0099CC"
    end
    
    return Dict(
        "attachments" => [
            Dict(
                "color" => color,
                "title" => alert.title,
                "text" => alert.description,
                "fields" => [
                    Dict("title" => "Severity", "value" => string(alert.severity), "short" => true),
                    Dict("title" => "Risk Score", "value" => string(alert.risk_score), "short" => true),
                    Dict("title" => "IOCs", "value" => join(alert.ioc_values, "\n"), "short" => false),
                    Dict("title" => "Tags", "value" => join(alert.tags, ", "), "short" => false)
                ],
                "footer" => "Vortex Threat Intelligence",
                "ts" => Dates.datetime2unix(alert.created_at)
            )
        ]
    )
end

"""
Format alert summary as markdown.
"""
function format_alert_markdown(alert::Alert)::String
    severity_emoji = if alert.severity == ALERT_CRITICAL
        "🔴"
    elseif alert.severity == ALERT_HIGH
        "🟠"
    elseif alert.severity == ALERT_MEDIUM
        "🟡"
    elseif alert.severity == ALERT_LOW
        "🟢"
    else
        "🔵"
    end
    
    io = IOBuffer()
    
    println(io, "## $severity_emoji $(alert.title)")
    println(io, "")
    println(io, "**Severity:** $(alert.severity)")
    println(io, "**Status:** $(alert.status)")
    println(io, "**Created:** $(alert.created_at)")
    println(io, "**Rule:** $(alert.rule_name)")
    println(io, "")
    println(io, "### Description")
    println(io, alert.description)
    println(io, "")
    println(io, "### IOCs")
    for value in alert.ioc_values
        println(io, "- `$value`")
    end
    println(io, "")
    println(io, "**Risk Score:** $(alert.risk_score)")
    println(io, "**Confidence:** $(alert.confidence)")
    println(io, "**Tags:** $(join(alert.tags, ", "))")
    
    return String(take!(io))
end
