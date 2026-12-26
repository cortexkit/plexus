//! One request per bot names every repository the person can be asked about, and
//! the vault keeps one card for the bot.

use super::bot_grants::{enter_grants_mode, grants_mode, grants_view, local};
use super::*;
use crate::github_identity::{PrefrontalRouteError, PrefrontalRoutePeer};
use crate::storage::github_bot_state::BotStage;

/// The vault's side of `manifest.propose_bindings`: one open card per list,
/// replaced when the asked-for repositories change.
#[derive(Default)]
pub(super) struct ListVault {
    /// The answer for a repository that isn't simply pending.
    decided: Mutex<BTreeMap<String, Value>>,
    /// What the vault answers instead, whatever it was asked.
    fixed: Mutex<Option<Result<Value, CkcredRouteError>>>,
    card: Mutex<(usize, Vec<String>)>,
}

impl ListVault {
    pub(super) fn answer(&self, params: &Value) -> Result<Value, CkcredRouteError> {
        if let Some(reply) = &*self.fixed.lock().unwrap() {
            return reply.clone();
        }
        let decided = self.decided.lock().unwrap();
        let mut asked = Vec::new();
        let mut repos = Vec::new();
        for repo in params["repos"].as_array().unwrap() {
            let name = repo.as_str().unwrap();
            let mut entry = decided.get(name).cloned().unwrap_or_else(|| {
                asked.push(name.to_owned());
                json!({"status":"pending"})
            });
            entry["repo"] = repo.clone();
            repos.push(entry);
        }
        let mut card = self.card.lock().unwrap();
        if card.1 != asked {
            *card = (card.0 + usize::from(!asked.is_empty()), asked);
        }
        Ok(if card.1.is_empty() {
            json!({"result":{"status":"none","repos":repos}})
        } else {
            open_card(card.0, repos)
        })
    }

    fn decide(&self, repository: &str, answer: Value) {
        self.decided
            .lock()
            .unwrap()
            .insert(repository.into(), answer);
    }

    fn fix(&self, reply: Value) {
        *self.fixed.lock().unwrap() = Some(Ok(reply));
    }
}

fn open_card(number: usize, repos: Vec<Value>) -> Value {
    json!({"result":{"status":"pending","proposal_id":proposal(number),
        "grant_id":format!("{number:032x}"),"card_id":format!("grant-card-{number}"),"repos":repos}})
}

fn proposal(number: usize) -> String {
    format!("{number:026}")
}

/// Agents and Projects. Both reads give no answer until they are set.
#[derive(Default)]
pub(super) struct Registry {
    fleet: Mutex<Option<Value>>,
    projects: Mutex<Option<Value>>,
    calls: Mutex<Vec<String>>,
}

impl PrefrontalRoutePeer for Registry {
    fn call(&self, operation: &str, _: Value) -> Result<Value, PrefrontalRouteError> {
        self.calls.lock().unwrap().push(operation.into());
        let answer = match operation {
            "agent.fleet_identity" => &self.fleet,
            "enumerate" => &self.projects,
            other => panic!("unexpected question: {other}"),
        };
        answer
            .lock()
            .unwrap()
            .clone()
            .ok_or(PrefrontalRouteError::NotSent)
    }
}

impl Registry {
    /// Place the Fonso under test in `project`, or in none.
    fn place(&self, project: Option<&str>) {
        let mut agent =
            json!({"agentId":AGENT,"displayName":"Ada","labels":[],"role":"head","tag":""});
        if let Some(project) = project {
            agent["project"] = json!({"id":project,"name":project});
        }
        *self.fleet.lock().unwrap() = Some(json!({"result":{"agents":[agent],"generation":1,
            "incarnation":"one","logPosition":0,"token":"one:1","unchanged":false}}));
    }

    /// Each project with the origin of every one of its folders.
    fn projects(&self, projects: &[(&str, &[&str])]) {
        let projects: Vec<_> = projects
            .iter()
            .map(|(id, origins)| {
                let roots: Vec<_> = origins
                    .iter()
                    .map(|origin| {
                        let (owner, repo) = origin.split_once('/').unwrap();
                        json!({"root":format!("/{origin}"),"identity":"unbound",
                            "approval":{"state":"unapproved"},"remotes":[
                            {"name":"origin","owner":owner,"repo":repo,"owned":true},
                            {"name":"upstream","owner":"octo-owner","repo":"upstream","owned":false}]})
                    })
                    .collect();
                json!({"projectId":id,"name":id,"roots":[],"implicit":false,"refKind":"local",
                    "rootRecords":roots})
            })
            .collect();
        *self.projects.lock().unwrap() = Some(json!({"result":{"projects":projects,
            "workspaces":[],"generation":1,"incarnation":"one"}}));
    }

    fn change_projects(&self, change: impl FnOnce(&mut Value)) {
        change(&mut self.projects.lock().unwrap().as_mut().unwrap()["result"]["projects"]);
    }
}

fn names(count: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("octo-owner/repo-{n:03}"))
        .collect()
}

impl Fixture {
    fn listed(&self, listing: InstallationRepositories) {
        *self.reader.snapshots.borrow_mut() = vec![listing];
    }

    fn selected(&self, repositories: &[&str]) {
        self.listed(listing(repositories));
    }

    /// The lists sent to the vault so far.
    fn lists(&self) -> Vec<Vec<String>> {
        let calls = self.vault.calls.lock().unwrap();
        calls
            .iter()
            .filter(|(method, _)| method != "manifest.propose_groups")
            .map(|(method, params)| {
                assert_eq!(method, "manifest.propose_bindings");
                assert_eq!(params["agent_id"], AGENT);
                assert_eq!(params["app_id"], 4617236);
                assert_eq!(params["app_slug"], SLUG);
                assert_eq!(params.as_object().unwrap().len(), 4);
                serde_json::from_value(params["repos"].clone()).unwrap()
            })
            .collect()
    }

    fn records(&self) -> Vec<BindingRecord> {
        self.store.github_manifest_bindings().unwrap()
    }

    /// The state of one repository, with the refusal's code if there is one.
    fn state(&self, repository: &str) -> (String, Option<String>) {
        let record = self.record_for(&handle(), repository);
        (record.state, record.refusal_code)
    }

    /// Each audit event as `(event, repository, proposal)`.
    fn events(&self) -> Vec<(String, String, Option<String>)> {
        self.store
            .list_audit("reserved:plexus")
            .unwrap()
            .into_iter()
            .map(|row| {
                let summary = row.args_redaction_summary.unwrap();
                let repository = summary.strip_prefix("repository=").unwrap().to_owned();
                (row.reason_code, repository, row.request_id)
            })
            .collect()
    }

    fn event_names(&self) -> Vec<String> {
        self.events().into_iter().map(|(name, ..)| name).collect()
    }
}

#[test]
fn ten_repositories_give_one_call_and_share_one_card() {
    let mut f = grants_mode();
    let ten = names(10);
    f.listed(InstallationRepositories::selected(
        ten.iter().rev().map(|name| name.to_uppercase()),
    ));
    f.discover();

    assert_eq!(f.lists(), std::slice::from_ref(&ten));
    let records = f.records();
    assert_eq!(records.len(), 10);
    for (record, name) in records.iter().zip(&ten) {
        assert_eq!(&record.repository, name);
        assert_eq!(record.state, "pending");
        assert_eq!(record.proposal_id, Some(proposal(1)));
        assert_eq!(record.card_id.as_deref(), Some("grant-card-1"));
    }
    let events = f.events();
    assert_eq!(events.len(), 10);
    assert!(events.iter().zip(&ten).all(|(event, name)| *event
        == (
            "github_manifest_proposed".to_owned(),
            name.clone(),
            Some(proposal(1))
        )));

    f.discover();
    assert_eq!(f.lists(), [ten.clone(), ten]);
    assert_eq!(f.records(), records);
    assert_eq!(f.events(), events);
}

#[test]
fn a_card_id_that_comes_later_is_saved_without_an_event_but_a_new_card_is_an_event() {
    let mut f = grants_mode();
    let mut filed = open_card(1, vec![json!({"repo":REPO,"status":"pending"})]);
    filed["result"]["card_id"] = Value::Null;
    f.vault.list.fix(filed.clone());
    f.discover();
    assert_eq!(f.record().card_id, None);
    filed["result"]["card_id"] = json!("grant-card-1");
    f.vault.list.fix(filed.clone());
    f.discover();
    assert_eq!(f.record().card_id.as_deref(), Some("grant-card-1"));
    assert_eq!(f.events().len(), 1);

    filed["result"]["proposal_id"] = json!(proposal(2));
    f.vault.list.fix(filed);
    f.discover();
    assert_eq!(f.event_names(), ["github_manifest_proposed"; 2]);
    assert_eq!(f.events()[1].2, Some(proposal(2)));
}

#[test]
fn repositories_leave_the_list_and_the_last_one_sends_an_empty_list() {
    let mut f = grants_mode();
    let [gone, archived, bound] = ["octo-owner/a", "octo-owner/b", "octo-owner/c"];
    f.selected(&[gone, archived, bound]);
    f.discover();

    f.selected(&[archived, bound]);
    f.discover();
    assert!(!f.record_for(&handle(), gone).present);

    let mut listing = listing(&[archived, bound]);
    listing.repositories[0].archived = true;
    f.listed(listing);
    f.discover();
    let record = f.record_for(&handle(), archived);
    assert_withdrawn(&record);
    let events = f.events();
    assert_eq!(
        events[events.len() - 1],
        (
            "github_manifest_card_withdrawn".into(),
            archived.into(),
            None
        )
    );

    f.store
        .observe_github_bot_grants(&grants_view(&[bound]), &local)
        .unwrap()
        .unwrap();
    f.discover();
    f.discover();
    let empty: [&str; 0] = [];
    assert_eq!(
        f.lists(),
        [
            &[gone, archived, bound][..],
            &[archived, bound],
            &[bound],
            &empty,
            &empty
        ]
    );
    assert_eq!(f.state(bound).0, "bound");
    assert_eq!(f.record_for(&handle(), archived), record);
}

#[test]
fn an_answered_card_that_is_not_settled_keeps_the_records_it_names() {
    let mut f = grants_mode();
    let [first, second] = ["octo-owner/a", "octo-owner/b"];
    f.selected(&[first]);
    f.discover();
    let answered = f.record_for(&handle(), first);

    let mut listing = listing(&[first, second]);
    listing.repositories[0].archived = true;
    f.listed(listing);
    f.vault.list.fix(open_card(
        1,
        vec![json!({"repo":second,"status":"pending"})],
    ));
    f.discover();
    assert_eq!(f.record_for(&handle(), first), answered);
    assert_eq!(f.state(second).0, "pending");

    f.vault.list.fix(open_card(
        2,
        vec![json!({"repo":second,"status":"pending"})],
    ));
    f.discover();
    assert_withdrawn(&f.record_for(&handle(), first));
    assert_eq!(
        f.record_for(&handle(), second).proposal_id,
        Some(proposal(2))
    );
}

#[test]
fn a_declined_repository_is_recorded_once_and_can_be_pending_again() {
    let mut f = grants_mode();
    f.discover();
    f.vault.list.decide(REPO, json!({"status":"declined"}));
    f.discover();
    f.discover();
    let record = f.record();
    assert_eq!(record.state, "declined");
    assert_eq!((record.proposal_id, record.card_id), (None, None));

    f.vault.list.decided.lock().unwrap().clear();
    f.discover();
    assert_eq!(f.record().state, "pending");
    assert_eq!(f.record().proposal_id, Some(proposal(2)));
    assert_eq!(
        f.event_names(),
        [
            "github_manifest_proposed",
            "github_manifest_declined",
            "github_manifest_proposed"
        ]
    );
}

#[test]
fn a_mixed_reply_decides_each_repository() {
    let mut f = grants_mode();
    let refusal = |code: &str| json!({"status":"refused","code":code,"class":"permanent"});
    let refused = [
        ("octo-owner/r1", "not_installed"),
        ("octo-owner/r2", "archived"),
        ("octo-owner/r3", "bound_to_other_agent"),
        ("octo-owner/r4", "repository_pending_other_agent"),
        ("octo-owner/r5", "a_code_added_later"),
    ];
    let [asked, bound] = ["octo-owner/a", "octo-owner/b"];
    for (repository, code) in refused {
        f.vault.list.decide(repository, refusal(code));
    }
    f.vault
        .list
        .decide(bound, json!({"status":"already_bound"}));
    let all: Vec<_> = [asked, bound]
        .into_iter()
        .chain(refused.map(|(repository, _)| repository))
        .collect();
    f.selected(&all);
    f.discover();

    assert_eq!(f.state(asked), ("pending".into(), None));
    assert_eq!(f.state(bound), ("awaiting_active".into(), None));
    assert_eq!(f.record_for(&handle(), bound).card_id, None);
    for (repository, code) in refused {
        assert_eq!(f.state(repository), ("observed".into(), Some(code.into())));
    }
    let events = f.event_names();
    assert_eq!(
        events,
        [
            "github_manifest_proposed",
            "github_manifest_proposal_refused:not_installed",
            "github_manifest_proposal_refused:archived",
            "github_manifest_proposal_refused:bound_to_other_agent",
            "github_manifest_proposal_refused:repository_pending_other_agent",
            "github_manifest_proposal_refused",
        ]
    );
    // The records alone show that nothing is new, also after a restart.
    f.progress = Progress::default();
    f.discover();
    assert_eq!(f.event_names(), events);
    assert!(!f.progress.ask_again_soon());

    f.vault
        .list
        .decide("octo-owner/r2", refusal("not_installed"));
    f.discover();
    assert_eq!(f.events().len(), events.len() + 1);
    f.vault.list.decided.lock().unwrap().clear();
    f.discover();
    assert_eq!(f.state("octo-owner/r2"), ("pending".into(), None));
}

#[test]
fn an_app_that_sees_everything_asks_only_for_the_fonsos_own_projects() {
    let mut f = grants_mode();
    let mut hundreds = names(400);
    hundreds.extend(["Octo-Owner/Mine", "octo-owner/shared", "octo-owner/foreign"].map(Into::into));
    f.listed(InstallationRepositories::all(hundreds));
    f.registry.place(Some("own"));
    f.registry.projects(&[
        (
            "own",
            &["octo-owner/mine", "octo-owner/shared", "octo-owner/unseen"],
        ),
        ("other", &["octo-owner/foreign", "OCTO-OWNER/Shared"]),
    ]);
    f.discover();
    assert_eq!(f.lists(), [["octo-owner/mine"]]);
    assert_eq!(f.records().len(), 1, "the other repositories got records");
    assert_eq!(f.record().state, "pending");

    // Without a project of its own, the Fonso has no repositories to ask for.
    f.registry.place(None);
    f.discover();
    assert_eq!(f.lists()[1], [""; 0]);
    assert_withdrawn(&f.record());
}

#[test]
fn at_most_sixty_four_are_asked_for_with_the_fonsos_own_first() {
    let mut f = grants_mode();
    let many = names(70);
    f.listed(InstallationRepositories::selected(many.clone()));
    let own = ["octo-owner/repo-068", "octo-owner/repo-069"];
    f.registry.place(Some("own"));
    f.registry.projects(&[("own", &own)]);
    f.discover();
    let mut expected: Vec<_> = own.map(str::to_owned).to_vec();
    expected.extend_from_slice(&many[..62]);
    assert_eq!(f.lists(), [expected]);

    // For an App with selected repositories, projects only set the order.
    *f.registry.fleet.lock().unwrap() = None;
    f.discover();
    assert_eq!(f.lists()[1], many[..64]);

    let borrowed: Vec<_> = many.iter().map(String::as_str).collect();
    f.listed(InstallationRepositories::all(many.clone()));
    f.registry.place(Some("own"));
    f.registry.projects(&[("own", &borrowed)]);
    f.discover();
    assert_eq!(f.lists()[2], many[..64]);
}

#[test]
fn a_vault_with_long_lists_hears_of_every_repository_with_the_fonsos_own_first() {
    let mut f = grants_mode();
    f.vault.long_lists.store(true, Ordering::SeqCst);
    let many = names(1_000);
    f.registry.place(Some("own"));
    f.registry.projects(&[("own", &["octo-owner/repo-099"])]);
    f.listed(InstallationRepositories::selected(many[..100].to_vec()));
    f.discover();
    let mut expected = vec![many[99].clone()];
    expected.extend_from_slice(&many[..99]);
    assert_eq!(f.lists()[0], expected);
    assert_eq!(f.records().len(), 100);

    f.listed(InstallationRepositories::selected(many));
    f.discover();
    assert_eq!(f.lists()[1].len(), 1_000);
    assert_eq!(f.lists()[1][0], "octo-owner/repo-099");
}

#[test]
fn a_list_that_fits_needs_no_projects() {
    let mut f = grants_mode();
    f.listed(InstallationRepositories::selected(names(64)));
    f.discover();
    assert_eq!(f.lists(), [names(64)]);
    assert!(f.registry.calls.lock().unwrap().is_empty());
}

/// Start with an open card, spoil the next look with `spoil`, and check that
/// the vault hears nothing and the card's record stays. Every spoiled look
/// would otherwise see no repository to ask for.
fn never_an_empty_list(case: &str, spoil: impl FnOnce(&mut Fixture)) {
    let mut f = grants_mode();
    f.registry.place(Some("own"));
    f.registry.projects(&[("own", &[REPO])]);
    f.discover();
    let before = (f.lists(), f.records(), f.events());
    assert_eq!(before.0.len(), 1, "{case}");
    spoil(&mut f);
    f.discover();
    assert_eq!((f.lists(), f.records(), f.events()), before, "{case}");
}

#[test]
fn a_look_that_cannot_tell_sends_no_list() {
    never_an_empty_list("read budget exhausted", |f| {
        while f.store.reserve_github_bot_read(SLUG, 16, NOW).unwrap() == BotReadAdmission::Reserved
        {
        }
        while f.store.reserve_github_bot_read(SLUG, 1, NOW).unwrap() == BotReadAdmission::Reserved {
        }
    });
    never_an_empty_list("vault unavailable", |f| {
        f.reader.snapshots.borrow_mut().clear();
    });
    never_an_empty_list("GitHub unavailable", |f| {
        *f.reader.fail_handle.borrow_mut() = Some(format!("github_app:{SLUG}"));
    });
    let too_many = InstallationRepositoriesFailure::TooMany.code();
    never_an_empty_list("installation_too_large", |f| {
        f.reader.fail_with.set(Some(too_many));
    });
    never_an_empty_list("a count that doesn't match", |f| {
        let mut listing = listing(&[]);
        listing.total_count = 1;
        f.listed(listing);
    });
    never_an_empty_list("a malformed name", |f| f.selected(&["octo-owner"]));
    never_an_empty_list("a repository listed twice", |f| {
        f.selected(&["octo-owner/a", "Octo-Owner/A"]);
    });
    never_an_empty_list("an unknown selection", |f| {
        let mut listing = listing(&[]);
        listing.repository_selection = "some".into();
        f.listed(listing);
    });
    never_an_empty_list("residence elsewhere or unknown", |f| {
        f.elsewhere.borrow_mut().insert(AGENT.into());
        f.selected(&[]);
    });
    never_an_empty_list("the Fonso leaves during the read", |f| {
        *f.reader.move_away.borrow_mut() = Some(f.lives_here.clone());
        f.selected(&[]);
    });
}

#[test]
fn a_fonso_that_leaves_after_the_read_sends_no_list() {
    let mut f = grants_mode();
    f.discover();
    f.selected(&[]);
    let asked = std::rc::Rc::new(Cell::new(0));
    let count = asked.clone();
    // It still lives here at the start of the look and right after the read.
    f.gate = Box::new(move |_| {
        count.set(count.get() + 1);
        count.get() <= 2
    });
    f.discover();
    assert_eq!(asked.get(), 3);
    assert_eq!(f.lists(), [[REPO]]);
    assert_eq!(f.record().card_id.as_deref(), Some("grant-card-1"));
}

#[test]
fn an_app_that_sees_everything_sends_no_list_while_projects_cannot_be_asked() {
    let everything = |f: &Fixture| f.listed(InstallationRepositories::all([REPO]));
    let mut f = grants_mode();
    everything(&f);
    f.registry.place(Some("own"));
    f.registry.projects(&[("own", &[REPO])]);
    f.discover();
    assert_eq!(f.lists(), [[REPO]], "the unspoiled look");

    never_an_empty_list("no answer about the Fonso", |f| {
        everything(f);
        *f.registry.fleet.lock().unwrap() = None;
    });
    never_an_empty_list("no answer about the projects", |f| {
        everything(f);
        *f.registry.projects.lock().unwrap() = None;
    });
    never_an_empty_list("a folder that couldn't be read", |f| {
        everything(f);
        f.registry.change_projects(|projects| {
            let root = &mut projects[0]["rootRecords"][0];
            root["remotes"] = json!([]);
            root["remotesError"] = json!("permission denied");
        });
    });
    never_an_empty_list("a registry that lists no folders", |f| {
        everything(f);
        f.registry.change_projects(|projects| {
            projects[0].as_object_mut().unwrap().remove("rootRecords");
        });
    });
}

/// A reader during whose read something else happens.
struct Meanwhile<'a> {
    reader: &'a Reader,
    happens: &'a dyn Fn(),
}

impl InstallationReader for Meanwhile<'_> {
    fn repositories(&self, credential_id: &str) -> Result<InstallationRepositories, String> {
        (self.happens)();
        self.reader.repositories(credential_id)
    }
}

/// One look during whose installation read something changes.
fn look_while(f: &mut Fixture, change: impl Fn(&PlexusStore)) {
    DiscoveryPass {
        store: &f.store,
        vault: &f.vault,
        reader: &Meanwhile {
            reader: &f.reader,
            happens: &|| change(&f.store),
        },
        lives_here: f.gate.as_ref(),
        agent_projects: &f.agent_projects,
        repository_registry: Some(&f.repository_registry),
        progress: &mut f.progress,
    }
    .discover(NOW)
    .unwrap();
}

#[test]
fn a_look_that_loses_the_vaults_view_sends_no_list() {
    let mut f = grants_mode();
    f.discover();
    let before = (f.lists(), f.records());
    f.selected(&[]);
    look_while(&mut f, PlexusStore::lose_github_vault_view);
    assert_eq!((f.lists(), f.records()), before);
}

#[test]
fn a_look_before_the_vaults_view_asks_nothing_and_the_next_one_sends_the_list() {
    let mut f = Fixture::new();
    f.selected(&["octo-owner/a", "octo-owner/b"]);
    f.discover();
    assert_eq!(f.reader.calls.get(), 0);
    assert!(f.vault.calls.lock().unwrap().is_empty());

    enter_grants_mode(&f.store);
    f.discover();
    assert_eq!(f.lists(), [["octo-owner/a", "octo-owner/b"]]);
    assert_eq!(f.records().len(), 2);
}

#[test]
fn a_reply_that_does_not_answer_the_list_changes_nothing_and_is_logged_once() {
    let [a, b] = ["octo-owner/a", "octo-owner/b"];
    let pending = |repo: &str| json!({"repo":repo,"status":"pending"});
    let good = open_card(7, vec![pending(a), pending(b)]);
    let changed = |change: fn(&mut Value)| {
        let mut reply = good.clone();
        change(&mut reply["result"]);
        reply
    };
    for (case, reply) in [
        ("too few", open_card(7, vec![pending(a)])),
        ("none", open_card(7, vec![])),
        (
            "too many",
            open_card(7, vec![pending(a), pending(b), pending(b)]),
        ),
        ("another order", open_card(7, vec![pending(b), pending(a)])),
        (
            "another name",
            open_card(7, vec![pending(a), pending("octo-owner/c")]),
        ),
        (
            "another spelling",
            open_card(7, vec![pending(a), pending("Octo-Owner/B")]),
        ),
        (
            "pending without a card",
            json!({"result":{"status":"none","repos":[pending(a),pending(b)]}}),
        ),
        (
            "an unknown status",
            changed(|r| r["repos"][0]["status"] = json!("later")),
        ),
        (
            "a refusal without a code",
            changed(|r| r["repos"][0]["status"] = json!("refused")),
        ),
        (
            "no card id member",
            changed(|r| {
                r.as_object_mut().unwrap().remove("card_id");
            }),
        ),
        ("an empty card id", changed(|r| r["card_id"] = json!(""))),
        (
            "a malformed proposal id",
            changed(|r| r["proposal_id"] = json!("7")),
        ),
        (
            "a malformed grant id",
            changed(|r| r["grant_id"] = json!("7")),
        ),
    ] {
        let mut f = grants_mode();
        f.selected(&[a, b]);
        f.discover();
        let before = (f.records(), f.events());
        f.vault.list.fix(reply);
        f.discover();
        f.discover();
        assert_eq!((f.records(), f.events()), before, "{case}");
        assert!(!f.progress.ask_again_soon(), "{case}");
        assert_eq!(
            f.progress.logged,
            [format!("propose:{SLUG}:invalid_manifest_reply")].into(),
            "{case}"
        );
        f.vault.list.fix(good.clone());
        f.discover();
        assert_eq!(f.record_for(&handle(), a).proposal_id, Some(proposal(7)));
        assert!(f.progress.logged.is_empty(), "a new failure is news again");
    }
}

impl Fixture {
    /// The methods the vault was asked, in order.
    fn asked(&self) -> Vec<String> {
        let calls = self.vault.calls.lock().unwrap();
        calls.iter().map(|(method, _)| method.clone()).collect()
    }

    fn groups(&self, reply: Result<Value, CkcredRouteError>) {
        *self.vault.groups.lock().unwrap() = Some(reply);
    }
}

const LIST: &str = "manifest.propose_bindings";
const GROUPS: &str = "manifest.propose_groups";

#[test]
fn new_permission_groups_are_asked_for_once_in_each_look_after_the_bots() {
    let mut f = grants_mode();
    f.selected(&[REPO]);
    for (reply, status) in [
        (json!({"status":"none","rows":0}), GroupsStatus::None),
        (
            json!({"status":"pending","card_id":"card-1","rows":39}),
            GroupsStatus::Pending,
        ),
        // The card isn't with Approvals yet, and a newer vault says more.
        (
            json!({"status":"pending","rows":39,"later":true}),
            GroupsStatus::Pending,
        ),
    ] {
        f.vault.calls.lock().unwrap().clear();
        f.groups(Ok(json!({"result":reply})));
        f.discover();
        assert_eq!(f.asked(), [LIST, GROUPS]);
        assert_eq!(f.progress.groups_status, Some(status));
        assert!(f.progress.logged.is_empty());
        assert!(!f.progress.ask_again_soon());
    }
}

#[test]
fn a_vault_without_the_groups_question_is_asked_quietly_until_it_has_it() {
    for reply in [
        json!({"code":"method_not_found"}),
        json!({"code":"unknown_method"}),
        json!({"result":{"error":{"code":"unknown_method"}}}),
    ] {
        let mut f = grants_mode();
        f.selected(&[REPO]);
        f.groups(Ok(reply.clone()));
        f.discover();
        f.discover();
        assert_eq!(f.asked(), [LIST, GROUPS, LIST, GROUPS], "{reply}");
        assert!(f.progress.logged.is_empty(), "no warning: {reply}");
        assert!(!f.progress.ask_again_soon(), "{reply}");
        // It was updated meanwhile.
        f.groups(Ok(
            json!({"result":{"status":"pending","card_id":"card-1","rows":39}}),
        ));
        f.discover();
        assert_eq!(f.progress.groups_status, Some(GroupsStatus::Pending));
    }
}

#[test]
fn a_failed_groups_question_is_asked_again_like_the_lists() {
    let refused = |class: &str| json!({"result":{"error":{"code":"new_code","class":class}}});
    for (reply, soon) in [
        (Ok(refused("transient")), true),
        (Err(CkcredRouteError::NotSent), true),
        (Ok(refused("permanent")), false),
        (Ok(json!({"result":{"status":"later","rows":0}})), false),
    ] {
        let mut f = grants_mode();
        f.selected(&[REPO]);
        f.groups(reply.clone());
        f.discover();
        f.discover();
        assert_eq!(f.asked(), [LIST, GROUPS, LIST, GROUPS], "{reply:?}");
        assert_eq!(f.progress.ask_again_soon(), soon, "{reply:?}");
        assert_eq!(f.progress.logged.len(), 1, "logged once: {reply:?}");
        f.groups(Ok(json!({"result":{"status":"none","rows":0}})));
        f.discover();
        assert!(f.progress.logged.is_empty(), "a new failure is news again");
        assert!(!f.progress.ask_again_soon());
    }
}

#[test]
fn a_vault_without_the_operation_is_asked_at_the_ordinary_interval() {
    for reply in [
        json!({"code":"unknown_method"}),
        json!({"code":"unsupported_method"}),
        json!({"error":{"code":"unknown_method","message":"no such method"}}),
        json!({"result":{"error":{"code":"unknown_method"}}}),
        json!({"result":{"error":{"code":"not_found","class":"permanent"}}}),
    ] {
        let mut f = grants_mode();
        f.vault.list.fix(reply.clone());
        f.discover();
        f.discover();
        assert_eq!(
            f.lists(),
            [[REPO], [REPO]],
            "only the new operation: {reply}"
        );
        assert!(f.records().is_empty(), "{reply}");
        assert!(f.events().is_empty(), "{reply}");
        assert!(!f.progress.ask_again_soon(), "{reply}");
        assert_eq!(f.progress.logged, ["propose_bindings".into()].into());
    }
}

#[test]
fn only_a_failure_that_ends_by_itself_is_asked_again_soon_and_leaves_the_card() {
    let refused = |code: &str, class: &str| json!({"result":{"error":{"code":code,"class":class}}});
    for (reply, soon, code) in [
        // A code that this version doesn't know counts by its class.
        (Ok(refused("fleet_unnamed", "transient")), true, None),
        (Ok(refused("github_unavailable", "transient")), true, None),
        (Ok(json!({"code":"module_warming"})), true, None),
        (Err(CkcredRouteError::NotSent), true, None),
        (Ok(json!({"code":"invalid_params"})), false, None),
        (
            Ok(refused("holder_not_bound", "permanent")),
            false,
            Some("holder_not_bound"),
        ),
        (
            Ok(refused("installation_too_large", "permanent")),
            false,
            Some("installation_too_large"),
        ),
    ] {
        let mut f = grants_mode();
        f.discover();
        let (before, events) = (f.records(), f.events().len());
        *f.vault.list.fixed.lock().unwrap() = Some(reply.clone());
        f.discover();
        f.discover();
        assert_eq!(f.progress.ask_again_soon(), soon, "{reply:?}");
        match code {
            None => assert_eq!(
                (f.records(), f.events().len()),
                (before, events),
                "{reply:?}"
            ),
            Some(code) => {
                assert_eq!(f.state(REPO), ("observed".into(), Some(code.into())));
                assert_eq!(f.record().card_id, None);
                assert_eq!(f.events().len(), events + 1, "{reply:?}");
            }
        }
        *f.vault.list.fixed.lock().unwrap() = None;
        f.discover();
        assert!(!f.progress.ask_again_soon());
        assert_eq!(f.state(REPO), ("pending".into(), None));
    }
}

/// `(stage, card, waiting, refused as repository=code)`
fn bot_state(f: &Fixture) -> (BotStage, Option<String>, Vec<String>, Vec<String>) {
    let bot = f.store.github_bot_state(AGENT).unwrap();
    assert_eq!(bot.slug.as_deref(), Some(SLUG));
    let refused = bot
        .refused
        .iter()
        .map(|refused| format!("{}={}", refused.repository, refused.code))
        .collect();
    match bot.waiting {
        Some(waiting) => (bot.stage, waiting.card_id, waiting.repositories, refused),
        None => (bot.stage, None, vec![], refused),
    }
}

fn stage(f: &Fixture) -> BotStage {
    bot_state(f).0
}

/// Without a repository to ask for there is no record of any, so the look
/// itself has to leave the note that tells "nothing" from "not looked yet".
#[test]
fn a_complete_look_leaves_a_note_when_there_is_nothing_to_ask_for() {
    let mut f = grants_mode();
    assert_eq!(stage(&f), BotStage::SettingUp);
    // Agents and Projects doesn't say which of these are in the Fonso's projects.
    f.listed(InstallationRepositories::all([REPO]));
    f.discover();
    assert_eq!(stage(&f), BotStage::SettingUp);

    f.registry.place(None);
    f.discover();
    assert_eq!(f.lists(), [Vec::<String>::new()]);
    assert_eq!(stage(&f), BotStage::NoRepository);
    // A look that can't tell now takes nothing back.
    f.registry.place(Some("own"));
    f.discover();
    assert_eq!(stage(&f), BotStage::NoRepository);
    // Without news a look doesn't write.
    f.store.sql_for_test(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER no_news BEFORE UPDATE ON github_installation_look
             BEGIN SELECT RAISE(ABORT, 'written again'); END;",
        )
    });
    f.registry.place(None);
    f.discover();
    f.store
        .sql_for_test(|conn| conn.execute_batch("DROP TRIGGER no_news"));

    f.registry.place(Some("own"));
    f.registry.projects(&[("own", &[REPO])]);
    f.discover();
    assert_eq!(
        bot_state(&f),
        (
            BotStage::WaitingForApproval,
            Some("grant-card-1".into()),
            vec![REPO.into()],
            vec![]
        )
    );
}

#[test]
fn switching_a_bot_off_forgets_the_last_look() {
    let mut f = grants_mode();
    f.selected(&[]);
    f.discover();
    assert_eq!(stage(&f), BotStage::NoRepository);
    f.store.retire_github_agent(AGENT).unwrap();
    assert_eq!(stage(&f), BotStage::Disabled);
    f.store.put_github_handle(&handle()).unwrap();
    assert_eq!(stage(&f), BotStage::SettingUp);
}

/// An older version filed a card per repository itself. Such a card can also
/// expire, be held by another program or end for good.
#[test]
fn the_records_of_an_older_version_have_a_state_too() {
    for (state, card, stage, refused) in [
        (
            "pending",
            Some("card-1"),
            BotStage::WaitingForApproval,
            None,
        ),
        ("card_conflict", None, BotStage::WaitingForApproval, None),
        ("awaiting_active", Some("card-1"), BotStage::SettingUp, None),
        (
            "declined",
            Some("card-1"),
            BotStage::NoRepository,
            Some("declined"),
        ),
        (
            "expired",
            Some("card-1"),
            BotStage::NoRepository,
            Some("expired"),
        ),
        ("terminal", None, BotStage::NoRepository, Some("terminal")),
    ] {
        let f = Fixture::new();
        let mut record = BindingRecord::observed(&handle(), REPO);
        record.state = state.into();
        record.card_id = card.map(str::to_owned);
        assert!(f.store.save_github_manifest_binding(&record, None).unwrap());
        let (found, found_card, waiting, found_refused) = bot_state(&f);
        assert_eq!(found, stage, "{state}");
        let waits = stage == BotStage::WaitingForApproval;
        assert_eq!(found_card.as_deref(), card.filter(|_| waits), "{state}");
        assert_eq!(waiting.len(), usize::from(waits), "{state}");
        let refused: Vec<_> = refused
            .iter()
            .map(|code| format!("{REPO}={code}"))
            .collect();
        assert_eq!(found_refused, refused, "{state}");
        // A repository that the App no longer sees says nothing any more.
        f.store
            .observe_github_manifest_installation(&handle(), &[])
            .unwrap();
        assert_eq!(bot_state(&f), (BotStage::SettingUp, None, vec![], vec![]));
    }
}

/// Each bot takes a read and a question, so the one whose card was just
/// answered goes first. The others still follow in the same round.
#[test]
fn a_round_begins_with_the_answered_bot_and_reads_the_projects_once() {
    let mut f = grants_mode();
    let earlier = f.add_earlier_handle();
    let agent = |id: &str| {
        json!({"agentId":id,"displayName":id,"labels":[],"role":"head","tag":"",
            "project":{"id":"pj","name":"pj"}})
    };
    *f.registry.fleet.lock().unwrap() = Some(json!({"result":{
        "agents":[agent(AGENT), agent(&earlier.agent_id)],"generation":1,
        "incarnation":"one","logPosition":0,"token":"one:1","unchanged":false}}));
    f.registry.projects(&[("pj", &[REPO])]);
    let mut everything = listing(&[REPO]);
    everything.repository_selection = "all".into();
    f.listed(everything);

    for (answered, order) in [
        (None, ["aaa", SLUG]),
        (Some(SLUG), [SLUG, "aaa"]),
        (None, ["aaa", SLUG]),
    ] {
        f.progress
            .look_first(answered.into_iter().map(str::to_owned).collect());
        f.vault.calls.lock().unwrap().clear();
        f.registry.calls.lock().unwrap().clear();
        f.discover();
        let calls = f.vault.calls.lock().unwrap();
        let asked: Vec<_> = calls
            .iter()
            .filter(|(method, _)| method == "manifest.propose_bindings")
            .map(|(_, params)| {
                assert_eq!(params["repos"], json!([REPO]));
                params["app_slug"].as_str().unwrap()
            })
            .collect();
        assert_eq!(asked, order);
        let questions = f.registry.calls.lock().unwrap();
        let listed = questions.iter().filter(|name| *name == "enumerate");
        assert_eq!(listed.count(), 1);
    }
}
