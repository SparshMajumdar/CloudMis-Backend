/**
 * analyzeCVSSData()
 * Calculates CVSS base scores and severity labels for each finding.
 * Implements a simplified version of CVSS v3.1 formula for base metrics.
 */

export const analyzeCVSSData = (dataArray) => {
    return dataArray.map((item) => {
        const baseScore = calculateBaseCVSS(item);
        return {
            ...item,
            cvssScore: parseFloat(baseScore.toFixed(1)),
            severityLabel: scoreToSeverity(baseScore),
        };
    });
};

/**
 * calculateBaseCVSS()
 * Simplified CVSS v3.1 scoring function using common fields
 * that could appear in your feature-engineered AWS misconfig data.
 */
function calculateBaseCVSS(item) {
    // ✅ Default metric weights (CVSS v3.1 inspired)
    const weights = {
        AV: { Network: 0.85, Adjacent: 0.62, Local: 0.55, Physical: 0.2 },
        AC: { Low: 0.77, High: 0.44 },
        PR: { None: 0.85, Low: 0.62, High: 0.27 },
        UI: { None: 0.85, Required: 0.62 },
        CIA: { None: 0.0, Low: 0.22, High: 0.56 },
    };

    // Extract normalized fields (fallbacks ensure no crashes)
    const AV = weights.AV[item.attackVector] || 0.85;
    const AC = weights.AC[item.attackComplexity] || 0.77;
    const PR = weights.PR[item.privilegesRequired] || 0.62;
    const UI = weights.UI[item.userInteraction] || 0.85;
    const C = weights.CIA[item.confidentialityImpact] || 0.22;
    const I = weights.CIA[item.integrityImpact] || 0.22;
    const A = weights.CIA[item.availabilityImpact] || 0.22;

    // Exploitability sub-score
    const exploitability = 8.22 * AV * AC * PR * UI;

    // Impact sub-score
    const impact = 1 - (1 - C) * (1 - I) * (1 - A);

    // Base Score (CVSS v3.1 approximate)
    let baseScore = 0;
    if (impact <= 0) {
        baseScore = 0;
    } else {
        const impactSub = 6.42 * impact;
        baseScore = Math.min(impactSub + exploitability, 10);
    }

    // Environmental factor: public exposure or remediation
    if (item.exposure === "Public") baseScore += 0.5;
    if (item.remediationAvailable) baseScore -= 0.3;

    // Clamp between 0–10
    baseScore = Math.max(0, Math.min(10, baseScore));

    return baseScore;
}

/**
 * scoreToSeverity()
 * Maps CVSS numerical score → qualitative label
 */
function scoreToSeverity(score) {
    if (score >= 9.0) return "Critical";
    if (score >= 7.0) return "High";
    if (score >= 4.0) return "Medium";
    if (score > 0.0) return "Low";
    return "None";
}
