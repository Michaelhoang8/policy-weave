<script lang="ts">
  import { onMount } from 'svelte';
  import Editor from './Editor.svelte';
  import type { Scope, Finding, Exception, Resource, Report, Evaluation, Receipt } from './types';
  type Tab = 'candidate' | 'compare' | 'controls' | 'receipts' | 'source';
  let tab = $state<Tab>('candidate');
  let meta = $state<{
    rules: Record<string, string>;
    scope: Scope;
    pack: { sha256: string };
  } | null>(null);
  let busy = $state(true),
    error = $state(''),
    notice = $state('Opening the local evaluator…');
  let plan = $state(''),
    rightPlan = $state(''),
    label = $state('Baseline fixture');
  let controls = $state<Record<string, boolean>>({}),
    scope = $state<Scope>({ audience: '', subjects: [], admin_ports: [] });
  let subjectText = $state(''),
    portText = $state('22, 3389');
  let evaluation = $state<Evaluation | null>(null),
    dirty = $state(true),
    editing = $state(false);
  let selected = $state(''),
    selectedFinding = $state('');
  let exceptions = $state<Exception[]>([]),
    exceptionOpen = $state(false),
    owner = $state(''),
    reason = $state(''),
    hours = $state(24);
  let note = $state(''),
    saving = $state(false),
    saveRequest: Record<string, unknown> | null = null;
  let version = $state(0),
    history = $state<
      { revision: number; created_at: string; sha256: string; status: string; note: string }[]
    >([]),
    receipt = $state<Receipt | null>(null);
  let comparison = $state<{
    left: Evaluation;
    right: Evaluation;
    delta: {
      removed: Finding[];
      added: Finding[];
      retained: Finding[];
      left_gaps: number;
      right_gaps: number;
    };
  } | null>(null);
  let source = $state('');
  let inspectComparison = $state(true),
    comparedResource = $state('aws_iam_role.release');
  const comparedResources = $derived(
    comparison
      ? [
          ...new Set(
            [...comparison.left.report.projection, ...comparison.right.report.projection].map(
              (item) => item.address,
            ),
          ),
        ]
      : [],
  );
  const report = $derived(evaluation?.report);
  const resource = $derived(report?.projection.find((item) => item.address === selected));
  const findings = $derived(report?.findings.filter((item) => item.resource === selected) ?? []);
  const gaps = $derived(report?.gaps.filter((item) => item.resource === selected) ?? []);
  const finding = $derived(report?.findings.find((item) => item.id === selectedFinding));
  const short = (hash: string) => hash.slice(0, 12);
  const statusName = (value: string) =>
    ({
      blocked: 'Blocking findings',
      'review-required': 'Review required',
      'clear-under-profile': 'Clear under profile',
      'accepted-with-exceptions': 'Exceptions recorded',
    })[value] ?? value;
  function jsonText(value: unknown) {
    return JSON.stringify(value, null, 2);
  }
  function documentText(item: Resource | undefined) {
    if (!item) return '';
    if (item.display_json) return item.display_json;
    if (typeof item.after === 'object' && item.after !== null) {
      for (const key of ['assume_role_policy', 'policy'])
        if (typeof item.after[key] === 'string') return item.after[key] as string;
    }
    return item.display_json ?? jsonText(item.after);
  }
  async function api(path: string, data?: unknown) {
    const response = await fetch(path, {
      method: data === undefined ? 'GET' : 'POST',
      headers: data === undefined ? {} : { 'Content-Type': 'application/json' },
      body: data === undefined ? undefined : JSON.stringify(data),
      signal: AbortSignal.timeout(15000),
    });
    const value = await response.json();
    if (!response.ok) throw new Error(value.error ?? `Request failed (${response.status})`);
    return value;
  }
  async function task(operation: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = '';
    try {
      await operation();
    } catch (value) {
      error = value instanceof Error ? value.message : 'Request failed.';
    } finally {
      busy = false;
    }
  }
  function changed() {
    dirty = true;
    comparison = null;
    saveRequest = null;
    notice = 'Draft changed. Evaluate to refresh findings and source bindings.';
  }
  function input(text: string) {
    return {
      plan: text,
      controls,
      scope: {
        ...scope,
        subjects: subjectText
          .split('\n')
          .map((value) => value.trim())
          .filter(Boolean),
        admin_ports: portText.split(',').map((value) => Number(value.trim())),
      },
      exceptions,
    };
  }
  async function run() {
    const next: Evaluation = await api('/api/evaluate', input(plan));
    evaluation = next;
    dirty = false;
    saveRequest = null;
    if (!next.report.projection.some((item) => item.address === selected))
      selected = next.report.projection[0]?.address ?? '';
    selectedFinding = next.report.findings.find((item) => item.resource === selected)?.id ?? '';
    notice = `Evaluated ${next.report.counts.evaluated} of ${next.report.counts.resources} resources with OPA ${next.report.engine.version}.`;
  }
  async function refreshHistory() {
    const next = await api('/api/history');
    version = next.version;
    history = next.history;
  }
  async function loadExample(name: string) {
    const next = await api('/api/examples/' + name);
    plan = next.plan;
    label = name === 'baseline' ? 'Baseline fixture' : 'Tightened fixture';
    exceptions = [];
    editing = false;
    changed();
    await run();
  }
  function choose(item: Resource) {
    selected = item.address;
    selectedFinding = report?.findings.find((value) => value.resource === item.address)?.id ?? '';
    exceptionOpen = false;
  }
  async function upload(event: Event, right = false) {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file) return;
    await task(async () => {
      if (file.size > 1500000)
        throw new Error('The local profile accepts plan files up to 1.5 MB.');
      const text = await file.text();
      if (right) {
        rightPlan = text;
        comparison = null;
      } else {
        plan = text;
        label = file.name;
        exceptions = [];
        changed();
        editing = true;
      }
    });
    (event.target as HTMLInputElement).value = '';
  }
  async function save() {
    if (!evaluation || dirty) return;
    if (!saveRequest)
      saveRequest = {
        ticket: evaluation.ticket,
        evaluation_sha256: evaluation.sha256,
        expected_version: version,
        request_id: crypto.randomUUID(),
        note,
      };
    receipt = await api('/api/receipts', saveRequest);
    receipt = await api(`/api/receipts/${receipt!.revision}`);
    await refreshHistory();
    saving = false;
    notice = `Receipt ${receipt!.revision} saved. Evidence remains tied to its evaluation time.`;
    tab = 'receipts';
    saveRequest = null;
  }
  async function addException() {
    if (!finding || !report || dirty) return;
    if (!Number.isInteger(hours) || hours < 1 || hours > 168)
      throw new Error('Choose an expiry from 1 to 168 hours.');
    const entry: Exception = {
      rule: finding.rule,
      resource: finding.resource,
      resource_sha256: finding.resource_sha256,
      context_sha256: report.context_sha256,
      reason,
      owner,
      expires_at: new Date(Date.now() + hours * 3600000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
    };
    exceptions = [
      ...exceptions.filter(
        (item) => !(item.rule === entry.rule && item.resource === entry.resource),
      ),
      entry,
    ];
    changed();
    await run();
    exceptionOpen = false;
    notice = 'Scoped exception recorded in this draft. Save a receipt to retain it.';
  }
  onMount(() => {
    (async () => {
      try {
        meta = await api('/api/meta');
        controls = Object.fromEntries(Object.keys(meta!.rules).map((rule) => [rule, true]));
        scope = {
          audience: meta!.scope.audience,
          subjects: [...meta!.scope.subjects],
          admin_ports: [...meta!.scope.admin_ports],
        };
        subjectText = scope.subjects.join('\n');
        portText = scope.admin_ports.join(', ');
        await refreshHistory();
        rightPlan = (await api('/api/examples/hardened')).plan;
        await loadExample('baseline');
        source = jsonText(await api('/api/source/trust'));
      } catch (value) {
        error = value instanceof Error ? value.message : 'Could not initialize.';
        notice = 'Initialization failed. Reload after checking the local service.';
      } finally {
        busy = false;
      }
    })();
  });
</script>

<svelte:head><title>Policy Weave · plan review</title></svelte:head>
<a class="skip" href="#workspace">Skip to review</a>
<header class="masthead">
  <a class="brand" href="/" aria-label="Policy Weave home">
    <svg viewBox="0 0 34 34" aria-hidden="true">
      <path d="M5 7h24M5 17h24M5 27h24M10 3v28M24 3v28" /><circle cx="10" cy="17" r="4" /><circle
        cx="24"
        cy="7"
        r="4"
      />
    </svg><span>Policy Weave<small>Infrastructure review</small></span>
  </a>
  <nav aria-label="Workspace sections">
    {#each [['candidate', 'Plan review'], ['compare', 'Compare'], ['controls', 'Controls'], ['receipts', 'Receipts'], ['source', 'Sources']] as item}<button
        class:active={tab === item[0]}
        aria-current={tab === item[0] ? 'page' : undefined}
        onclick={() => (tab = item[0] as Tab)}
      >
        {item[1]}
      </button>{/each}
  </nav>
  <a class="legacy" href="/legacy/">ABAC laboratory</a>
</header>
<div class="connection">
  <span class="live-dot"></span><span>Local OPA {report?.engine.version ?? '1.23.0'}</span><span
    class="divider"
  >
    /
  </span><span>Terraform plan profile 1.2</span><span class="connection-end">
    {meta ? `Pack ${short(meta.pack.sha256)}` : 'Loading controls'}
  </span>
</div>
<main id="workspace">
  <div class="notice" class:error={!!error} role={error ? 'alert' : 'status'}>
    {error || notice}
  </div>
  {#if tab === 'candidate'}
    <section class="toolbar" aria-label="Plan controls">
      <div>
        <span class="eyebrow">Candidate</span>
        <h1>{label}</h1>
      </div>
      <div class="actions">
        <button disabled={busy || !meta} onclick={() => task(() => loadExample('baseline'))}>
          Baseline
        </button><button
          disabled={busy || !meta}
          onclick={() => task(() => loadExample('hardened'))}
        >
          Tightened
        </button><label class="upload" class:disabled={busy || !meta}>
          Open plan<input
            aria-label="Open Terraform plan"
            type="file"
            accept=".json,application/json"
            disabled={busy || !meta}
            onchange={(event) => upload(event)}
          />
        </label><button class="primary" disabled={busy || !meta} onclick={() => task(run)}>
          {busy ? 'Evaluating…' : 'Evaluate plan'}
        </button>
      </div>
    </section>
    {#if report}
      <div class="outcome" class:stale={dirty}>
        <div class="outcome-label">
          <span class:warning={report.status !== 'clear-under-profile'} class="status-dot"
          ></span><strong>{dirty ? 'Unevaluated draft' : statusName(report.status)}</strong>
        </div>
        <span><b>{report.counts.blocking}</b> blocking</span><span>
          <b>{report.counts.gaps}</b> review gaps
        </span><span>
          <b>{report.counts.evaluated}/{report.counts.resources}</b> resources assessed
        </span><button disabled={busy || dirty} onclick={() => (saving = !saving)}>
          Save receipt
        </button>
      </div>
      {#if saving}<form
          class="save-bar"
          onsubmit={(event) => {
            event.preventDefault();
            task(save);
          }}
        >
          <label>
            Review note<input
              bind:value={note}
              maxlength="1000"
              required
              disabled={busy}
              oninput={() => (saveRequest = null)}
              placeholder="What did you inspect?"
            />
          </label><span>Expected revision {version}</span><button
            class="primary"
            disabled={busy || dirty}
          >
            Save immutable receipt
          </button><button
            type="button"
            disabled={busy}
            onclick={() =>
              task(async () => {
                await refreshHistory();
                saveRequest = null;
                notice = 'History refreshed; draft retained.';
              })}
          >
            Refresh history
          </button>
        </form>{/if}
      <div class="review-layout">
        <aside class="resource-rail" aria-label="Resources">
          <div class="rail-heading">
            <h2>Resources</h2>
            <span>{report.projection.length}</span>
          </div>
          {#each report.projection as item}<button
              class="resource"
              class:selected={selected === item.address}
              onclick={() => choose(item)}
            >
              <span class="resource-type">{item.type.replace('aws_', '')}</span><strong>
                {item.address.split('.').slice(1).join('.')}
              </strong><span class="resource-foot">
                <span>{item.actions.join(' / ')}</span><span
                  class:issue-count={report.findings.some((f) => f.resource === item.address)}
                >
                  {report.findings.filter((f) => f.resource === item.address).length} findings
                </span>
              </span>
            </button>{/each}
          <div class="rail-scope">
            <strong>Static guardrails</strong>
            <p>Candidate state only. No cloud connection or effective-permission decision.</p>
          </div>
        </aside>
        <section class="source-pane" aria-label="Selected source">
          <div class="pane-heading">
            <div>
              <span class="eyebrow">
                {editing ? 'Submitted plan' : 'Sanitized source projection'}
              </span>
              <h2>
                {editing
                  ? 'Edit candidate JSON'
                  : (resource?.type.replace('aws_', '') ?? 'Select a resource')}
              </h2>
            </div>
            <button disabled={busy} onclick={() => (editing = !editing)}>
              {editing ? 'Inspect resource' : 'Edit plan'}
            </button>
          </div>
          <div class="source-path">
            {editing ? 'Exact submitted JSON text' : resource?.source_pointer}
          </div>
          <div class="code-area">
            {#if editing}<Editor
                value={plan}
                readonly={busy}
                label="Terraform plan JSON"
                onchange={(value) => {
                  if (value !== plan) {
                    plan = value;
                    changed();
                  }
                }}
              />{:else}<Editor
                value={documentText(resource)}
                readonly
                label="Selected resource source"
              />{/if}
          </div>
          <div class="source-foot">
            <span>
              {editing
                ? 'Only submitted plan text is evaluated.'
                : 'Sensitive fields withheld. Unrelated variables, configuration and prior state omitted.'}
            </span><code>{short(report.raw_sha256)}</code>
          </div>
        </section>
        <aside class="findings-pane" aria-label="Resource findings">
          <div class="pane-heading">
            <h2>Review</h2>
            <span>{findings.length + gaps.length} items</span>
          </div>
          <div class="findings-scroll">
            {#each findings as item}<button
                class="finding"
                class:chosen={selectedFinding === item.id}
                onclick={() => {
                  selectedFinding = item.id;
                  exceptionOpen = false;
                }}
              >
                <span class="finding-rule">
                  {item.rule}<b class:excepted={item.disposition === 'exception'}>
                    {item.disposition === 'exception' ? 'Exception' : 'Blocking'}
                  </b>
                </span><strong>{meta?.rules[item.rule]}</strong>
                <p>{item.message}</p>
              </button>{/each}{#each gaps as item}<div class="gap">
                <span class="gap-label">Review gap</span><strong>{item.field}</strong>
                <p>{item.reason}</p>
              </div>{/each}{#if !findings.length && !gaps.length}<div class="clear-state">
                <span class="check-mark">✓</span>
                <h3>No findings for this resource</h3>
                <p>Only enabled controls and supported fields were assessed.</p>
              </div>{/if}{#if finding}<div class="trace">
                <span class="eyebrow">Finding trace</span>
                <dl>
                  <dt>Statement</dt>
                  <dd>{finding.statement >= 0 ? finding.statement : 'Resource attribute'}</dd>
                  <dt>Policy pointer</dt>
                  <dd><code>{finding.policy_pointer ?? finding.field}</code></dd>
                  <dt>Resource digest</dt>
                  <dd><code>{short(finding.resource_sha256)}</code></dd>
                </dl>
                <button disabled={busy || dirty} onclick={() => (exceptionOpen = !exceptionOpen)}>
                  Review exception
                </button>{#if exceptionOpen}<form
                    class="exception-form"
                    onsubmit={(event) => {
                      event.preventDefault();
                      task(addException);
                    }}
                  >
                    <label>
                      Reviewer label<input
                        required
                        maxlength="100"
                        bind:value={owner}
                        disabled={busy}
                      />
                    </label><label>
                      Reason<textarea required maxlength="1000" bind:value={reason} disabled={busy}
                      ></textarea>
                    </label><label>
                      Expires in hours<input
                        type="number"
                        min="1"
                        max="168"
                        step="1"
                        bind:value={hours}
                        disabled={busy}
                      />
                    </label>
                    <p>Local review record. This is not an authenticated approval.</p>
                    <button class="primary" disabled={busy || dirty}>Apply scoped exception</button>
                  </form>{/if}
              </div>{/if}
          </div>
        </aside>
      </div>
      <div class="review-footer">
        <span>Evaluated {report.as_of}</span><span>
          {report.exceptions.filter((item) => item.state === 'valid').length} valid exceptions
        </span><span>Original plan SHA-256 <code>{short(report.raw_sha256)}</code></span>
      </div>
    {:else}<div class="empty-state">
        {busy ? 'Preparing the plan review…' : 'Load a plan to begin.'}
      </div>{/if}
  {:else if tab === 'compare'}
    <section class="toolbar">
      <div>
        <span class="eyebrow">Two candidates</span>
        <h1>Plan comparison</h1>
      </div>
      <div class="actions">
        <label class="upload" class:disabled={busy}>
          Open right plan<input
            type="file"
            aria-label="Open right Terraform plan"
            disabled={busy}
            onchange={(event) => upload(event, true)}
          />
        </label><button
          class="primary"
          disabled={busy || !meta}
          onclick={() =>
            task(async () => {
              comparison = await api('/api/compare', {
                left: input(plan),
                right: input(rightPlan),
              });
              notice = 'Both candidate plans evaluated with the same controls and scope.';
            })}
        >
          Compare candidates
        </button>
      </div>
    </section>
    {#if comparison}<div class="comparison-summary">
        <strong>{comparison.delta.removed.length} findings removed</strong><span>
          {comparison.delta.added.length} added
        </span><span>{comparison.delta.retained.length} retained</span><span>
          {comparison.delta.left_gaps} / {comparison.delta.right_gaps} review gaps remain
        </span>
      </div>{/if}
    {#if comparison}<div class="compare-mode">
        <label>
          <span id="compare-resource-label">Resource</span><select
            aria-labelledby="compare-resource-label"
            bind:value={comparedResource}
          >
            {#each comparedResources as address}<option value={address}>{address}</option>{/each}
          </select>
        </label><button onclick={() => (inspectComparison = !inspectComparison)}>
          {inspectComparison ? 'Edit full candidate JSON' : 'Inspect resource projections'}
        </button>
        <p>Formatted, sanitized resource projections. Submitted input digests remain unchanged.</p>
      </div>{/if}
    <div class="compare-editors">
      <section class="source-pane">
        <div class="pane-heading">
          <h2>Left · {label}</h2>
          {#if !comparison || !inspectComparison}<span>Exact submitted JSON text</span>{:else}<span>
              Evaluated projection
            </span>{/if}
        </div>
        <div class="code-area">
          {#if comparison && inspectComparison}<Editor
              value={documentText(
                comparison.left.report.projection.find((item) => item.address === comparedResource),
              ) || 'null'}
              readonly
              label="Left resource projection"
            />{:else}<Editor
              value={plan}
              readonly={busy}
              label="Left candidate JSON"
              onchange={(value) => {
                if (value !== plan) {
                  plan = value;
                  changed();
                }
              }}
            />{/if}
        </div>
      </section>
      <section class="source-pane">
        <div class="pane-heading">
          <h2>Right · alternative</h2>
          {#if !comparison || !inspectComparison}<span>Exact submitted JSON text</span>{:else}<span>
              Evaluated projection
            </span>{/if}
        </div>
        <div class="code-area">
          {#if comparison && inspectComparison}<Editor
              value={documentText(
                comparison.right.report.projection.find(
                  (item) => item.address === comparedResource,
                ),
              ) || 'null'}
              readonly
              label="Right resource projection"
            />{:else}<Editor
              value={rightPlan}
              readonly={busy}
              label="Right candidate JSON"
              onchange={(value) => {
                if (value !== rightPlan) {
                  rightPlan = value;
                  comparison = null;
                }
              }}
            />{/if}
        </div>
      </section>
    </div>
    {#if comparison}<div class="comparison-results">
        <h2>Finding differences</h2>
        {#each [['removed', 'Removed'], ['added', 'Added'], ['retained', 'Retained']] as group}{#each comparison.delta[group[0] as 'removed' | 'added' | 'retained'] as item}<div
              class="difference"
            >
              <span class:removed={group[0] === 'removed'}>{group[1]}</span><code>
                {item.rule}
              </code><strong>{item.resource}</strong><span>{item.message}</span>
            </div>{/each}{/each}
        <p>
          These are two evaluated candidate documents. No deployed before/after state is asserted.
        </p>
      </div>{/if}
  {:else if tab === 'controls'}
    <section class="toolbar">
      <div>
        <span class="eyebrow">Fixed Rego pack</span>
        <h1>Controls & scope</h1>
      </div>
      <button
        class="primary"
        disabled={busy || !meta}
        onclick={() =>
          task(async () => {
            await run();
            tab = 'candidate';
          })}
      >
        Evaluate current plan
      </button>
    </section>
    <div class="controls-layout">
      <section class="control-list">
        <h2>Guardrails</h2>
        {#each Object.entries(meta?.rules ?? {}) as [rule, name]}<label class="control">
            <input
              type="checkbox"
              checked={controls[rule]}
              disabled={busy}
              onchange={(event) => {
                controls = { ...controls, [rule]: event.currentTarget.checked };
                changed();
              }}
            /><span><code>{rule}</code><strong>{name}</strong></span><span>
              {controls[rule] ? 'Enabled' : 'Not assessed'}
            </span>
          </label>{/each}
        <p>Disabling a control creates a review gap. It cannot produce a complete-pack pass.</p>
      </section>
      <section class="scope-form">
        <h2>Declared boundaries</h2>
        <label>
          Exact OIDC audience<input bind:value={scope.audience} disabled={busy} oninput={changed} />
        </label><label>
          Approved subject claims · one per line<textarea
            rows="5"
            bind:value={subjectText}
            disabled={busy}
            oninput={changed}></textarea>
        </label><label>
          Administrative TCP ports<input bind:value={portText} disabled={busy} oninput={changed} />
        </label>
        <p>
          Exact subject claims accept both current immutable-ID and older GitHub formats. The tool
          does not authenticate tokens or discover organization ownership.
        </p>
        <details>
          <summary>What this pack does not decide</summary>
          <p>
            Effective IAM access, service-control policies, resource policies, permission
            boundaries, attachments, deployment state and cloud account posture are outside this
            pack.
          </p>
          <p>
            Wildcard permission checks are conservative even when a separate Deny or condition would
            restrict actual authorization.
          </p>
        </details>
      </section>
    </div>
    {#if report?.exceptions.length}<section class="exception-list">
        <h2>Current exception states</h2>
        {#each report.exceptions as item}<div>
            <code>{item.rule}</code><strong>{item.resource}</strong><span>{item.state}</span><span>
              {item.expires_at}
            </span><button
              disabled={busy}
              onclick={() => {
                exceptions = exceptions.filter(
                  (value) => !(value.rule === item.rule && value.resource === item.resource),
                );
                changed();
              }}
            >
              Remove from draft
            </button>
          </div>{/each}
      </section>{/if}
  {:else if tab === 'receipts'}
    <section class="toolbar">
      <div>
        <span class="eyebrow">Immutable local records</span>
        <h1>Review receipts</h1>
      </div>
      <button disabled={busy} onclick={() => task(refreshHistory)}>Refresh history</button>
    </section>
    <div class="receipts-layout">
      <section class="receipt-list">
        {#each history as item}<button
            class:selected={receipt?.revision === item.revision}
            onclick={() =>
              task(async () => {
                receipt = await api(`/api/receipts/${item.revision}`);
              })}
          >
            <span>Revision {item.revision}<b>{statusName(item.status)}</b></span><strong>
              {item.note}
            </strong><small>{item.created_at}</small>
          </button>{/each}{#if !history.length}<p>
            No receipts saved yet. Evaluate a candidate, then save your review note.
          </p>{/if}
      </section>
      <section class="receipt-detail">
        {#if receipt}<div class="pane-heading">
            <div>
              <span class="eyebrow">Receipt {receipt.revision}</span>
              <h2>{statusName(receipt.payload.review.status)}</h2>
            </div>
            <a class="button primary" href={`/api/receipts/${receipt.revision}/download`}>
              Download JSON
            </a>
          </div>
          <p class="receipt-note">{receipt.payload.note}</p>
          <dl class="receipt-facts">
            <dt>Evaluated</dt>
            <dd>{receipt.payload.review.as_of}</dd>
            <dt>Saved</dt>
            <dd>{receipt.created_at}</dd>
            <dt>Findings / gaps</dt>
            <dd>{receipt.payload.review.counts.findings} / {receipt.payload.review.counts.gaps}</dd>
            <dt>Receipt SHA-256</dt>
            <dd><code>{receipt.sha256}</code></dd>
          </dl>
          <p class="scope-note">
            Historical evidence at its evaluation time. Exception expiry and current source changes
            require a new evaluation.
          </p>
          <div class="receipt-code">
            <Editor value={receipt.display_json ?? ''} readonly label="Saved review JSON" />
          </div>{:else}<div class="empty-state">
            Select a receipt to inspect its bound evidence.
          </div>{/if}
      </section>
    </div>
  {:else}
    <section class="toolbar">
      <div>
        <span class="eyebrow">Published source & authored fixtures</span>
        <h1>Source provenance</h1>
      </div>
      <a
        class="button"
        href="https://github.com/aws-actions/configure-aws-credentials/tree/4301ae5f0fe2aedb2a2daf8468f1ae9df53bbf06"
        target="_blank"
        rel="noreferrer"
      >
        Upstream example
      </a>
    </section>
    <div class="sources-layout">
      <section>
        <h2>GitHub OIDC trust example</h2>
        <p>
          The trust-policy syntax comes from the official AWS credentials action, pinned to a commit
          and retained with its MIT license.
        </p>
        <dl>
          <dt>Repository</dt>
          <dd>aws-actions/configure-aws-credentials</dd>
          <dt>Revision</dt>
          <dd><code>4301ae5f0fe2</code></dd>
          <dt>Local plans</dt>
          <dd>Terraform 1.17.2 · AWS provider 6.74.0</dd>
          <dt>Runtime</dt>
          <dd>OPA 1.23.0 · fixed Rego source</dd>
        </dl>
        <h3>What is authored here</h3>
        <p>
          Example organization/account identifiers, broad-policy mutations, administrative ingress
          and access-key resources are controlled local fixtures. No AWS account was deployed or
          assessed.
        </p>
        <p>
          Terraform ran with placeholder credentials, loopback endpoints, refresh disabled and no
          apply operation.
        </p>
        <h3>Review limits</h3>
        <p>
          Plan-time unknowns and unsupported shapes remain explicit gaps. Attachments are not
          resolved. Sensitive-marked values are withheld; unrelated variables, configuration and
          prior state are not retained.
        </p>
      </section>
      <section class="source-pane">
        <div class="pane-heading">
          <h2>Published trust example</h2>
          <span>Placeholder identifiers retained</span>
        </div>
        <div class="code-area">
          <Editor value={source} readonly label="Published trust-policy example" />
        </div>
      </section>
    </div>
  {/if}
</main>
<footer class="app-footer">
  <span>Local review only</span><span>Plan JSON → bounded facts → OPA → immutable receipt</span><a
    href="https://toronto.ubisoft.com/wp-content/plugins/psl_smartrecruiters/download-job.php?identifier=744000164031149"
    target="_blank"
    rel="noreferrer"
  >
    Role reference
  </a>
</footer>
