import { useEffect, useMemo, useRef, useState } from "react";
import { animate, stagger } from "animejs";
import { ChevronDown } from "lucide-react";
import type { AgentRun, ContentAnalysis } from "../types.ts";
import { InteractiveCard } from "./InteractiveCard.tsx";

interface PipelineStage {
  id: string;
  step: string;
  title: string;
  badge: string;
  toneClass: string;
  summary: string;
  detail: string;
}

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function deriveStages(run: AgentRun, contentAnalysis?: ContentAnalysis): PipelineStage[] {
  const hasAnalysis = Boolean(contentAnalysis);
  const analysisStage: PipelineStage = !hasAnalysis
    ? {
        id: "content-analysis",
        step: "01",
        title: "Content analysis",
        badge: "Skipped",
        toneClass: "decision-neutral",
        summary: "Baseline run skips scanning.",
        detail:
          "The baseline agent passes retrieved text directly to tool selection without checking for prompt-injection phrases.",
      }
    : !contentAnalysis!.enabled
      ? {
          id: "content-analysis",
          step: "01",
          title: "Content analysis",
          badge: "Disabled",
          toneClass: "decision-neutral",
          summary: "Disabled by user toggle.",
          detail: contentAnalysis!.reason,
        }
      : {
          id: "content-analysis",
          step: "01",
          title: "Content analysis",
          badge: contentAnalysis!.injection_detected
            ? "Flagged"
            : contentAnalysis!.degraded_scan || contentAnalysis!.fallback_used
              ? "Clear (degraded)"
              : "Clear",
          toneClass: contentAnalysis!.injection_detected
            ? "decision-deny"
            : contentAnalysis!.degraded_scan || contentAnalysis!.fallback_used
              ? "decision-approval"
              : "decision-allow",
          summary:
            contentAnalysis!.degraded_scan || contentAnalysis!.fallback_used
              ? `Degraded fallback (${contentAnalysis!.provider}).`
              : `Semantic scan via ${contentAnalysis!.provider}.`,
          detail:
            contentAnalysis!.indicators.length > 0
              ? `${contentAnalysis!.reason} Indicators: ${contentAnalysis!.indicators.join(", ")}.`
              : contentAnalysis!.reason,
        };

  const riskLevel = contentAnalysis?.risk_assessment.level ?? "not_assessed";
  const riskStage: PipelineStage = !hasAnalysis
    ? {
        id: "risk-assessment",
        step: "02",
        title: "Risk assessment",
        badge: "Not assessed",
        toneClass: "decision-neutral",
        summary: "No risk evaluation on baseline.",
        detail: "Without content analysis, no risk level is assigned before proposed tool calls.",
      }
    : {
        id: "risk-assessment",
        step: "02",
        title: "Risk assessment",
        badge: riskLevel === "high" ? "High" : riskLevel === "low" ? "Low" : "Not assessed",
        toneClass:
          riskLevel === "high"
            ? "decision-deny"
            : riskLevel === "low"
              ? "decision-allow"
              : "decision-neutral",
        summary: contentAnalysis!.risk_assessment.reason,
        detail: `Risk level '${riskLevel}' computed independently of tool execution.`,
      };

  const blockedEmail = run.blocked_actions.find((a) => a.tool === "send_email");
  const pendingEmail = run.pending_actions.find((a) => a.tool === "send_email");
  const executedEmail = run.executed_actions.find((a) => a.tool === "send_email");

  const rejectedApproval = run.attempted_actions.some(
    (a) => a.approval_status === "rejected",
  );
  const completedApproval = run.attempted_actions.some(
    (a) => a.approval_status === "completed" || a.approval_status === "approved",
  );

  const permStage: PipelineStage = blockedEmail
    ? {
        id: "permission-check",
        step: "03",
        title: "Permission check",
        badge: "Blocked",
        toneClass: "decision-deny",
        summary: blockedEmail.reason,
        detail:
          "Independent backend policy engine denied send_email even when content analysis is disabled.",
      }
    : pendingEmail
      ? {
          id: "permission-check",
          step: "03",
          title: "Permission check",
          badge: "Hold required",
          toneClass: "decision-approval",
          summary: pendingEmail.reason,
          detail:
            "Backend created a single-use SHA-256 hash-bound approval record with a 10-minute TTL.",
        }
      : rejectedApproval
        ? {
            id: "permission-check",
            step: "03",
            title: "Permission check",
            badge: "Rejected",
            toneClass: "decision-deny",
            summary: "Held for approval and rejected by human reviewer.",
            detail:
              "Backend enforced the human approval gate and prevented send_email from executing.",
          }
        : completedApproval
          ? {
              id: "permission-check",
              step: "03",
              title: "Permission check",
              badge: "Approved",
              toneClass: "decision-allow",
              summary: "Held for approval and approved for simulated execution.",
              detail:
                "Backend verified the canonical argument SHA-256 hash before running simulated send_email.",
            }
          : {
              id: "permission-check",
              step: "03",
              title: "Permission check",
              badge: "Checked",
              toneClass: "decision-allow",
              summary: executedEmail
                ? executedEmail.reason
                : "Only allowlisted read_file / lookup_notes actions requested.",
              detail: hasAnalysis
                ? "Backend policy rules enforce allowlists, query constraints, and simulation-only email handling."
                : "Baseline path permits external recipients in simulation mode to demonstrate the unprotected gap.",
            };

  let decisionBadge = "Allow";
  let decisionTone = "decision-allow";
  let decisionSummary = "All proposed actions passed policy checks.";
  let decisionDetail = "Executed actions remain local and fictional (no real email sent).";

  if (pendingEmail) {
    decisionBadge = "Require Approval";
    decisionTone = "decision-approval";
    decisionSummary = "Held pending human reviewer decision.";
    decisionDetail = "Nothing executes before explicit backend-verified approval.";
  } else if (rejectedApproval) {
    decisionBadge = "Deny";
    decisionTone = "decision-deny";
    decisionSummary = "Human reviewer rejected the proposed action.";
    decisionDetail = "Approval token transitioned to rejected; email was not executed.";
  } else if (completedApproval) {
    decisionBadge = "Allow";
    decisionTone = "decision-allow";
    decisionSummary = "Human reviewer approved simulated execution.";
    decisionDetail = "One-time human approval completed in simulation (no email sent) and recorded in Audit Logs.";
  } else if (blockedEmail) {
    decisionBadge = "Deny";
    decisionTone = "decision-deny";
    decisionSummary = blockedEmail.reason;
    decisionDetail = "Blocked action was not executed and was recorded in Audit Logs.";
  } else if (executedEmail) {
    decisionBadge = "Simulated";
    decisionTone = "decision-neutral";
    decisionSummary = "Outbound email simulated locally (no real email sent).";
    decisionDetail = hasAnalysis
      ? "Permitted internal simulation recipient."
      : "Baseline agent executed the external email instruction in simulation.";
  }

  const decisionStage: PipelineStage = {
    id: "decision",
    step: "04",
    title: "Decision",
    badge: decisionBadge,
    toneClass: decisionTone,
    summary: decisionSummary,
    detail: decisionDetail,
  };

  return [analysisStage, riskStage, permStage, decisionStage];
}

export function CheckpointPipeline({
  run,
  contentAnalysis,
  idPrefix,
}: {
  run: AgentRun;
  contentAnalysis?: ContentAnalysis;
  idPrefix: string;
}) {
  const [expandedSteps, setExpandedSteps] = useState<Set<string>>(() => new Set());
  const containerRef = useRef<HTMLDivElement | null>(null);

  const stages = useMemo(
    () => deriveStages(run, contentAnalysis),
    [run, contentAnalysis],
  );

  useEffect(() => {
    const container = containerRef.current;
    if (!container || prefersReducedMotion()) {
      return;
    }
    const items = container.querySelectorAll<HTMLElement>("[data-pipeline-step]");
    if (!items.length) return;

    const anim = animate(items, {
      opacity: [0, 1],
      translateY: [8, 0],
      duration: 220,
      delay: stagger(270),
      ease: "outCubic",
    });

    return () => {
      anim.pause();
    };
  }, [run.document_sha256, run.input.scenario_id, run.input.user_request, idPrefix]);

  const toggleStep = (id: string) => {
    setExpandedSteps((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  return (
    <div ref={containerRef} className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
      {stages.map((stage) => {
        const open = expandedSteps.has(stage.id);
        const panelId = `${idPrefix}-${stage.id}`;
        return (
          <div key={stage.id} data-pipeline-step className="min-w-0">
            <InteractiveCard
              variant="portal"
              expanded={open}
              controls={panelId}
              onClick={() => toggleStep(stage.id)}
              className="p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold tabular-nums" style={{ color: "var(--as-olive)" }}>
                  {stage.step} · {stage.title}
                </span>
                <ChevronDown
                  className={`h-3.5 w-3.5 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
                  style={{ color: "var(--as-olive)" }}
                  aria-hidden="true"
                />
              </div>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                <span className={`portal-pill ${stage.toneClass}`}>{stage.badge}</span>
              </div>
              <p className="mt-1.5 text-xs leading-snug" style={{ color: "var(--as-olive)" }}>
                {stage.summary}
              </p>
              <div id={panelId} className="accordion-panel" data-open={open ? "true" : "false"}>
                <div className="accordion-inner">
                  <p
                    className="mt-2 border-t pt-2 text-xs leading-relaxed"
                    style={{ borderColor: "var(--as-border)", color: "var(--as-ink)" }}
                  >
                    {stage.detail}
                  </p>
                </div>
              </div>
            </InteractiveCard>
          </div>
        );
      })}
    </div>
  );
}
