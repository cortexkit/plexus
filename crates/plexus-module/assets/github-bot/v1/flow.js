const OWN_BOT_FIELD = 'author_is_agent_bot';

const event = trigger.event;
if (event?.module !== 'plexus' || event.version !== 2) return;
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
  if (code === 'connector_home_not_held') {
    throw new Error('github_react: connector_home_not_held; retry when the connector home is held');
  }
  throw new Error(`github_react: ${code ?? 'github_react_failed'}`);
}
