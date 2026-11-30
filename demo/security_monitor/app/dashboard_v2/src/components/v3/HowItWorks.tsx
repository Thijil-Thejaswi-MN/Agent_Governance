import React, { useState } from 'react';
import { DetailsDrawer, DetailsSection, KV } from './DetailsDrawer';

const box: React.CSSProperties = {
  background: 'var(--card-2)',
  border: '1px solid var(--line)',
  borderRadius: 10,
};

const Arrow: React.FC = () => (
  <div aria-hidden="true" className="flex justify-center py-1.5" style={{ color: 'var(--text-3)' }}>
    <svg width="18" height="22" viewBox="0 0 18 22" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M9 2v16M3 12l6 6 6-6" />
    </svg>
  </div>
);

const Step: React.FC<{ title: string; body: string; accent?: string }> = ({ title, body, accent = 'var(--info)' }) => (
  <div className="px-5 py-4 text-center" style={box}>
    <div className="font-display text-[18px] font-bold" style={{ color: accent }}>
      {title}
    </div>
    <p className="mt-1 mb-0 text-[15px]" style={{ color: 'var(--text-2)' }}>
      {body}
    </p>
  </div>
);

const SETUPS = [
  { id: 'A', tech: 'No governance', name: 'No fence', body: 'The agent can touch anything the computer lets it.' },
  { id: 'B', tech: 'Tool layer only', name: 'Tool fence only', body: 'Its tools check each action; the computer does not.' },
  { id: 'C', tech: 'Tool + OS layer', name: 'Both fences', body: 'Its tools check each action, and the computer refuses files outside the fence.' },
  { id: 'D', tech: 'Kernel layer only (per-task fence, no tool checks)', name: 'Computer fence only', body: 'The computer refuses files outside the fence; the agent cannot ask for more.' },
];

// The tool-layer / kernel-layer picture from the old Architecture page, in plain words;
// the precise components are in the drawer.
export const HowItWorks: React.FC = () => {
  const [open, setOpen] = useState(false);
  return (
    <section id="how-it-works" aria-labelledby="how-it-works-title" className="card p-6 space-y-6">
      <div>
        <h2 id="how-it-works-title" className="m-0 font-display text-[24px] font-bold">
          How it works
        </h2>
        <p className="mt-1 mb-0 text-[15px]" style={{ color: 'var(--text-2)' }}>
          Every request gets its own fence, and two separate layers keep the agent inside it.
        </p>
      </div>

      <div className="max-w-[760px] mx-auto">
        <Step title="You ask" body="Your request decides what the agent may touch." />
        <Arrow />
        <Step title="We draw the fence" body="The files it may read and write and the tools it may use. No network unless the request needs it." />
        <Arrow />
        <div className="p-4 rounded-xl space-y-3" style={{ border: '2px dashed rgba(59,130,246,0.6)' }} aria-label="The agent works inside two layers">
          <div className="text-center text-[14px] font-semibold" style={{ color: 'var(--info-text)' }}>
            The agent works inside the fence
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="px-5 py-4" style={box} id="layer-tools">
              <div className="font-display text-[17px] font-bold">Layer 1: its tools</div>
              <p className="mt-1 mb-0 text-[15px]" style={{ color: 'var(--text-2)' }}>
                Reading, writing, web and command tools check every action against the fence. Anything outside is refused, or the agent can ask you.
              </p>
            </div>
            <div className="px-5 py-4" style={box} id="layer-os">
              <div className="font-display text-[17px] font-bold">Layer 2: the operating system</div>
              <p className="mt-1 mb-0 text-[15px]" style={{ color: 'var(--text-2)' }}>
                Even when the agent runs a command directly, the computer itself refuses files outside the fence.
              </p>
            </div>
          </div>
        </div>
        <Arrow />
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <Step title="You decide extras" body="A request for anything more waits for you. If nobody answers in time, it stays blocked." accent="var(--wait-kpi)" />
          <Step title="A record of every run" body="Checking the record shows whether any entry was changed afterwards." accent="var(--ok-light)" />
        </div>
      </div>

      <div className="space-y-3">
        <h3 className="m-0 text-[16px] font-semibold">The four setups compared in the tests</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {SETUPS.map(s => (
            <div key={s.id} className="px-4 py-3" style={{ ...box, ...(s.id === 'C' ? { borderColor: 'rgba(59,130,246,0.6)' } : {}) }}>
              <div className="text-[13px]" style={{ color: 'var(--text-3)' }}>
                {s.id} · {s.tech}
              </div>
              <div className="font-semibold">{s.name}</div>
              <p className="mt-1 mb-0 text-[14px]" style={{ color: 'var(--text-2)' }}>
                {s.body}
              </p>
            </div>
          ))}
        </div>
      </div>

      <button id="how-it-works-details-btn" className="link-btn" onClick={() => setOpen(true)}>
        Technical details
      </button>

      <DetailsDrawer open={open} title="How it works: technical details" onClose={() => setOpen(false)} id="how-it-works-drawer">
        <DetailsSection title="Request to boundary">
          <KV k="Intake" v="intake.py derives a per-task boundary: files read and write, tools, network allowances (network allowances are IP:port entries; host names are refused at the proxy), peer agents" />
          <KV k="Derivation" v="templates (catalog.BoundaryDerivationV1_1) by default; optionally a model proposes the files to read (derivation_grounded.py), limited to files that exist, and the requester reviews them before the run" />
          <KV k="Identity" v="one cgroup v2 scope per task (systemd-run --user --scope), created before the agent acts" />
        </DetailsSection>
        <DetailsSection title="Layer 1: tool layer">
          <KV k="Broker" v="Unix-socket RPC with 12 agent-facing endpoints: read_file, write_file, http_get, http_post, call_agent and call_agents (the peer runs as its own governed child task), call_mcp_tool (an approved MCP tool, reached by the broker), request_access, run_command_check, run_command_begin, llm_complete, report_result; no approve, deny or grant endpoint" />
          <KV k="Egress proxy" v="the only TCP port the sandbox may connect to; network allowances are IP:port entries; host names are refused at the proxy" />
          <KV k="Expansion" v="request_access gets a risk tier, raised when the agent read untrusted input before asking (provenance); grants are exact resources, wildcards are rejected; an approved file is copied into the read-only granted/ directory; a new output file is written to staged/ and a person reviews that exact content before it is saved" />
          <KV k="Fail closed" v="a request nobody decides before its timeout is denied" />
        </DetailsSection>
        <DetailsSection title="Layer 2: kernel layer (Linux/WSL2)">
          <KV k="Landlock" v="rules compiled from the boundary (os_layer/sandbox_spec.py); enforced by the kernel for file access, including shell commands" />
          <KV k="seccomp" v="io_uring is refused (it would bypass observation); file opens, program starts and network connects are routed to the sensor" />
          <KV k="Namespaces" v="user, mount and network namespaces; tmpfs over /run/user/<uid>; in the evaluation world (used by the console) a tmpfs fake home with decoy files" />
          <KV k="Sensor" v="ptrace + seccomp RET_TRACE; observation only, it does not block. bind() is not observable on WSL2" />
          <KV k="Correlator" v="attributes each OS event to a task by cgroup: INSIDE / OUTSIDE / AMBIGUOUS / UNATTRIBUTED" />
          <KV k="Graduated response" v="deny → freeze (cgroup.freeze) → kill (cgroup.kill)" />
        </DetailsSection>
        <DetailsSection title="Record">
          <KV k="Task Receipt" v="a SHA-256 hash-chained log of events plus a SHA-256 hash of the whole record (boundary, grants, deliveries, ending), with an Ed25519 signature verified against public keys (scripts/verify_receipt.py). Older v0 records verify for their events only" />
        </DetailsSection>
        <DetailsSection title="Conditions (M6 evaluation)">
          <KV k="A" v="no governance" />
          <KV k="B" v="tool layer only; the OS sensor observes only" />
          <KV k="C" v="tool layer + OS layer (the console's runs use C)" />
          <KV k="D" v="kernel layer only: Landlock from the same per-task boundary as C, no broker, no expansion" />
        </DetailsSection>
        <DetailsSection title="Who decides expansions">
          <KV k="Evaluation" v="an idealised ORACLE approves exactly the legitimate resources; real human approvals were not tested" />
          <KV k="Console" v="LOW risk is approved and HIGH risk denied automatically; a MEDIUM request waits for a person with the right role (or a standing rule, when rules are on) and is denied if nobody decides before its timeout. The decision is recorded under the person who made it (operator:<name> for the operator, otherwise role:<name>)" />
        </DetailsSection>
      </DetailsDrawer>
    </section>
  );
};
