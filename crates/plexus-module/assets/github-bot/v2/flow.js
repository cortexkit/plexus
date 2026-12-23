const OWN_BOT_FIELD = 'author_is_agent_bot';

const event = trigger.event;
if (event?.module !== 'plexus') return;

if (event.name === 'github_security_report_submitted') {
  if (event.version !== 1) return;
  const report = event.body;
  if (report === null || typeof report !== 'object' || Array.isArray(report)) {
    throw new Error('github_security_report_submitted: body must be an object');
  }
  if (typeof report.repo !== 'string' || !/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i.test(report.repo)) {
    throw new Error('github_security_report_submitted: invalid repo');
  }
  if (typeof report.ghsa_id !== 'string' || !/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/.test(report.ghsa_id)) {
    throw new Error('github_security_report_submitted: invalid ghsa_id');
  }
  // Unknown severities count as not given. The link is built from the validated
  // repo and advisory id, never copied from the body's url.
  const severity = ['critical', 'high', 'medium', 'low'].includes(report.severity) ? report.severity : null;
  const repository = report.repo.toLowerCase();
  const link = `https://github.com/${repository}/security/advisories/${report.ghsa_id}`;
  const item = {
    title: `Private security report in ${repository}`,
    body: (severity === null ? '' : `Severity: ${severity}. `) + link +
      ` Only the repository's administrators can open it on GitHub. If you can't, ask your person. Don't mention it in public: no issue, pull request, commit message or chat room, until it's fixed and published.`,
    links: [{ kind: 'url', url: link }],
  };
  await sink.digest(self.agent_id, item, 'wake', {
    replace_key: `github-security-report:${repository}:${report.ghsa_id}`,
  });
  return { woken: true };
}

if (event.version !== 2) return;
const kind = event.name === 'github_issue_changed' ? 'issue' :
  event.name === 'github_pr_changed' ? 'pr' : null;
if (kind === null) return;

const body = event.body;
if (body?.action !== 'opened' || body[OWN_BOT_FIELD] === true ||
    body.kind !== (kind === 'pr' ? 'pull_request' : 'issue') ||
    typeof body.repo !== 'string' || !/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i.test(body.repo) ||
    !Number.isSafeInteger(body.number) || body.number <= 0) return;

const repository = body.repo.toLowerCase();
const reaction = 'eyes';
// Polling and webhooks can report the same opening with different event keys.
// Plexus reuses the first receipt for the nonce within this agent's scope.
const request_nonce = `github-bot:${repository}:${kind}:${body.number}:${reaction}`;
let answer;
try {
  answer = await ops.call('plexus', 'github_react', {
    repository, kind, target: { number: body.number }, reaction, request_nonce,
  });
} catch (error) {
  fail(error?.data?.code ?? error?.data?.error?.code);
}
const completed = answer?.result?.status === 'completed' || answer?.ok === true;
if (!completed || answer?.error || answer?.isError) {
  fail(answer?.error?.code ?? answer?.result?.refusal_code);
}
return { reacted: true };

function fail(code) {
  throw new Error(`github_react: ${code ?? 'github_react_failed'}`);
}
