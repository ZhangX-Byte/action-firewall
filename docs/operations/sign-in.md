# Sign-in with OIDC

How to let callers and approvers use the accounts of your identity provider instead of fixed
tokens. The rules behind it are in
[ADR 0001, section 11](../adr/0001-upgrade-to-v1.md#sign-in-with-oidc).

- [What the gateway does and what it does not](#what-the-gateway-does-and-what-it-does-not)
- [Set up the identity provider](#set-up-the-identity-provider)
- [The file](#the-file)
- [Every key](#every-key)
- [Move from fixed tokens](#move-from-fixed-tokens)
- [When somebody leaves](#when-somebody-leaves)
- [If a sign-in fails](#if-a-sign-in-fails)

## What the gateway does and what it does not

`ACTION_FIREWALL_OIDC_CONFIG` names a file with the issuers that you trust. A request brings a
signed token (a JWT) as `Authorization: Bearer ...`, and the gateway checks its signature, issuer, audience and
times. It keeps no sessions and stores no token.

- **It does not get the token.** There is no login page of the provider and no redirect. Services get their token
  from the provider themselves. A person pastes one into the sign-in page of the console, where it
  stays in this browser tab until it expires.
- **A token counts for one use.** Tokens of callers and of approvers have different audiences.
  Otherwise an agent could approve its own actions with its own token.
- **Without the variable nothing changes.** Fixed tokens also go on working next to it.

All processes need the same file, like all other settings.

## Set up the identity provider

1. Create **two audiences** (in some products two API resources or client scopes), for example
   `action-firewall` for callers and `action-firewall-console` for approvers. A token must have
   exactly one audience: one that is also meant for another service is refused. Keycloak adds the audience
   `account` by itself: take the client scope `roles` away from the client.
2. Create **roles** for approvers, one per kind of decision, and put them into a claim **at the top level** of
   the token, as a list. Claims inside other claims, such as `realm_access.roles` of Keycloak,
   are not read. Add a mapper to a claim of its own there.
3. Choose the claim that says **who somebody is**. It has to be the same claim for callers and
   approvers of one issuer, or nobody could tell that a requester approves the own action. It
   must never be given to another person later. `sub` is safe. A name that people can change
   themselves is not.
4. Sign with `RS256` or `ES256`. Nothing else is accepted.
5. Let the tokens live briefly, minutes rather than hours. A token that was issued counts until it
   expires, also if the account was closed meanwhile.

## The file

```yaml
issuers:
  - issuer: https://login.example.com
    audience: action-firewall
    algorithms: [RS256]
    callers:
      tenant: shop
      principal_claim: sub
      agent_claim: agent

  - issuer: https://login.example.com
    audience: action-firewall-console
    algorithms: [RS256]
    required_amr: [mfa]
    approvers:
      tenant: shop
      principal_claim: sub
      roles_claim: firewall_roles
      roles:
        finance-lead: {routes: [finance]}
        security: {routes: [security, quarantine]}
        rules: {policy_admin: true}
```

```sh
ACTION_FIREWALL_OIDC_CONFIG=/etc/action-firewall/oidc.yaml action-firewall serve
```

An unknown key, a key without a value or two issuers that contradict each other stop the start. The message
names an unknown key or a missing value first. When those are corrected, it names all other mistakes together. The file has no secrets, but whoever can change it can give
themselves every right: protect it like the token maps.

The start does not wait for the provider. If it is down, `serve` runs and refuses its tokens
until it can read the keys.

## Every key

| Key | Default | Effect |
| --- | --- | --- |
| `issuer` | required | Exactly the `iss` of the tokens. `https`; `http` only for this machine |
| `audience` | required | The `aud` of the tokens. Different for callers and approvers |
| `algorithms` | required | `RS256`, `ES256` or both |
| `jwks_url` | from the discovery document | Where the keys are. The same in all entries of an issuer |
| `clock_skew` | `30s` | How far the clocks may differ. At most `60s` |
| `required_amr` | none | Methods that all have to be in the claim `amr`, such as `mfa` |
| `callers` | | An entry has either `callers` or `approvers` |
| `callers.tenant`, `callers.tenant_claim` | one is required | A fixed tenant, or the claim with it |
| `callers.principal_claim` | required | Who acts: the actor |
| `callers.principal_type` | `user` | The type of the actor |
| `callers.agent_claim` | none | The agent. If it is named here, a token without it is refused |
| `callers.subject_claim` | none | For whom the actor acts. It should hold the same kind of id as `principal_claim`, or nobody notices that a subject approves |
| `callers.subject_type` | `subject` | Only with `subject_claim` |
| `approvers.tenant`, `approvers.tenant_claim` | one is required | As above |
| `approvers.principal_claim` | required | Who approves. The same claim as for callers of this issuer |
| `approvers.roles_claim` | required | The claim with the roles, a list or one name |
| `approvers.roles` | required | What each role may do: `routes`, a list or `["*"]`, and `policy_admin`. Somebody without a role that is named here cannot sign in, because every approver can read the actions of the tenant |

**Ids.** Tenants and callers may have letters, digits and `_ . : -`, at most 128 characters, so an e-mail
address cannot be a caller. An approver may have any 128 visible characters. If an id comes from the
claim `email`, the token also needs `email_verified: true`. An id that does not fit is refused and never cut.

**One tenant, two issuers.** They share its people: the same id from both is the same person. If
that is not true in your organization, give each issuer a tenant of its own.

## Move from fixed tokens

1. Add the file. Fixed tokens still count, so nobody is locked out.
2. **Compare the ids.** Approvals, usage limits and access lists are bound to them. If `nina` was the
   approver until now and the provider says `8f2c...`, that is another person for the gateway:
   she could approve what she has requested as `nina`. Finish what waits first, or let the
   provider send the old ids.
3. **Compare the types.** `principal_type` and `subject_type` are part of what a limit counts. With another type
   than in `ACTION_FIREWALL_CALLER_TOKENS` the limits of these people start at zero.
4. Replace the entries of `access.callers` in your bundles if ids of agents have changed.
5. Remove the fixed tokens one by one. Keep one approver with `policy_admin` in a vault for the day when
   the provider is down.

## When somebody leaves

- Close the account or take the role away at the provider. New tokens do not have it then. A token that was
  issued before counts until it expires.
- **End the delegations** of the person. The gateway knows the roles of an OIDC user only from the token of
  that moment, so what somebody has lent to others lasts until its end, at most 14 days. A
  policy admin ends it on the page *Delegations* of the console.
- If a key of the provider was stolen, withdraw it there. The gateway reads the keys again after 10 minutes at the latest. If the provider
  does not answer, the known keys count for up to 24 hours. Restart the processes to forget them at once.

## If a sign-in fails

The answer is always `401` without a reason, so that nobody learns how to do it better. The log has the reason,
once a minute for each issuer and reason, and nothing from the token:

```text
action-firewall refused an OIDC token  issuer=https://login.example.com  reason="the audience is not the one for this use"
```

| Reason | Look at |
| --- | --- |
| `the audience is not the one for this use` | Somebody uses the token of a caller in the console or the other way round, or the token has more than one audience |
| `the issuer is not configured` | `issuer` has to be equal to `iss`, also in a slash at the end. The log does not repeat the one of the token |
| `the algorithm is not permitted` | `algorithms`, and the setting of the provider |
| `the issuer has no key with this id` | A new key. It is fetched at most every 30 seconds |
| `exp, iat or nbf is missing or not a time` | The provider leaves one out |
| `the token has expired`, `the token is not valid yet` | Get a new one. If it is new, compare the clocks |
| `a required authentication method is missing in amr` | The person has signed in without the second factor, or the provider does not send `amr` |
| `the email is not verified` | The account at the provider |
| `the claim "..." has no configured role` | The person has none of the names below `approvers.roles`. Compare them letter by letter |
| `the claim "..." is missing or not a list of names` | The mapper of the roles: the claim has to be at the top level of the token |
| `the claim "..." is missing or cannot be an id` | The claim for the tenant, the person or the agent is not in the token, or has characters that an id must not have, see [Every key](#every-key) |
| `action-firewall cannot read the keys of an OIDC issuer` | The network, the certificate or `jwks_url`. Redirects to another host are not followed |
