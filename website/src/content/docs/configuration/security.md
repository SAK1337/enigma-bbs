---
title: Security
description: "Password storage, two-factor authentication, and choosing secure transports for your board."
sidebar:
    order: 9
---
Unlike in the golden era of BBSing, modern Internet-connected systems are prone to hacking attempts, eavesdropping, etc. While plain-text passwords, insecure data over [Plain Old Telephone Service (POTS)](https://en.wikipedia.org/wiki/Plain_old_telephone_service), and so on was good enough then, modern systems must employ protections against attacks. ENiGMA½ comes with many security features that help keep the system and your users secure — not limited to:
* Passwords are **never** stored in plain-text, but instead are stored using [Password-Based Key Derivation Function 2 (PBKDF2)](https://en.wikipedia.org/wiki/PBKDF2). Even the system operator can _never_ know your password!
* Alternatives to insecure Telnet logins are built in: [SSH](https://en.wikipedia.org/wiki/Secure_Shell) and secure [WebSockets](https://en.wikipedia.org/wiki/WebSocket) for example.
* A built in web server with [TLS](https://en.wikipedia.org/wiki/Transport_Layer_Security) support (aka HTTPS).
* Optional SSH public key authentication for passwordless logins over secure transports.
* Optional [Two-Factor Authentication (2FA)](https://en.wikipedia.org/wiki/Multi-factor_authentication) via [One-Time-Password (OTP)](https://en.wikipedia.org/wiki/One-time_password) for users, supporting [Google Authenticator](https://support.google.com/accounts/answer/1066447), [Time-Based One-Time Password Algorithm (TOTP, RFC-6238)](https://tools.ietf.org/html/rfc6238), and [HMAC-Based One-Time Password Algorithm (HOTP, RFC-4266)](https://tools.ietf.org/html/rfc4226).

## Protecting Sensitive Configuration

`config.hjson` may contain secrets — the SSH host key passphrase, email credentials, FTN/BinkP session passwords, and more. To limit exposure:

* **Restrict file permissions.** The config file should be readable only by the OS user that runs ENiGMA½:
  ```bash
  chmod 600 /path/to/enigma-bbs/config/config.hjson
  ```
* **Restrict the SSH private key itself** in the same way:
  ```bash
  chmod 600 /path/to/enigma-bbs/config/security/ssh_private_key.pem
  ```
* Do not commit `config.hjson` to version control. Add it to `.gitignore` if you track your configuration in git.
* Limit OS-level read access to backup archives that include the config directory.

### Keeping Secrets Out of config.hjson

For stronger separation — especially in container or GitOps environments — ENiGMA½ supports two directives that let you keep sensitive values out of `config.hjson` entirely:

* **`@file:/path/to/secret`** — reads the value from a file at startup (trimming surrounding whitespace). Ideal for Docker/Podman secrets (`/run/secrets/…`) or any chmod-600 file on disk.
* **`@environment:VAR_NAME`** — reads the value from an environment variable.

These work for **any** string-valued config key. Examples:

```hjson
loginServers: {
    ssh: {
        privateKeyPass: "@file:/run/secrets/ssh_key_pass"
    }
}

email: {
    transport: {
        auth: {
            user: noreply@yourbbs.net
            pass: "@environment:SMTP_PASS"
        }
    }
}

scannerTossers: {
    ftn_bso: {
        binkp: {
            nodes: {
                "1:218/700": {
                    sessionPassword: "@file:/run/secrets/binkp_pass"
                }
            }
        }
    }
}
```

See [Configuration Files — Secret Files](config-files.md#secret-files) for the full reference and a complete list of supported `@environment:` type coercions.

:::caution
If `privateKeyPass` is left blank in your config, the SSH host key will be used without a passphrase. This is acceptable if the key file itself is properly permission-restricted and the host is otherwise secured.
:::

## User Names
A new user name, whether chosen at sign-up or set with `oputil user rename`, must match `users.usernamePattern`. The default allows letters, digits, spaces and the symbols `~!@#$%^&*()-_+.`, but rejects a name that starts with a dash (`-`). Existing accounts are not checked again. If you set your own `users.usernamePattern`, it replaces the default, so add `(?!-)` after the `^` if you want the same rule.

## Failed Login Limits
Three limits under `users.failedLogin` slow down password guessing. All are on by default:

```hjson
users: {
    failedLogin: {
        disconnect: 3
        lockAccount: 9
        autoUnlockMinutes: 360
        perAddress: 10
        perAddressWindowMinutes: 10
    }
}
```

* **`disconnect`**: after this many failed logins on one connection, the caller is disconnected. `0` never disconnects.
* **`lockAccount`**: after this many failed logins in a row for one account, from anywhere, the account is locked. `autoUnlockMinutes` unlocks it again after that long (`0` leaves it to the sysop: `./oputil.js user activate USERNAME`). `0` never locks.
* **`perAddress`**: the failed logins one address may make per `perAddressWindowMinutes`, across telnet, SSH, the web terminal, NNTP and the REST API together. Past that, each further password check from the address waits before it runs: 1, 2, 4, then 5 seconds. They run one at a time: while one of the address's checks is under way, the next waits its turn, for at most 30 seconds before it goes ahead anyway. Nothing is refused because of the address (though under a flood the board-wide limit below can turn a check away). The budget refills evenly over the window, so the waits are gone a few minutes after the failures stop. A login that succeeds gives back only its own attempt; it does not refill the budget. `0` turns the per-address limit off. Reconnecting does not reset it, as it does `disconnect`.

On every server, the REST API included, the wait comes before the user name is looked up, and a name that does not exist uses up the address's budget just as a wrong password does. Neither the wait nor the budget tells whether an account exists.

### Behind a Proxy
An address that may stand for many callers is never slowed: loopback (`127.0.0.0/8`, `::1`), any address in `trustedProxies` (by default loopback and the private ranges, where a proxy on the same host, a tunnel, a container gateway or a LAN proxy shows up), and a connection with no usable address. Only the board-wide limit below applies to those. An IPv6 address counts per /64, since one subscriber normally holds a whole /64.

Behind a TCP proxy or tunnel (HAProxy in TCP mode, nginx `stream`, Cloudflare Spectrum, and so on), telnet, SSH and NNTP callers all arrive from the proxy's address. If that address is public and not in `trustedProxies`, all callers through it share one budget. While someone is guessing through the proxy, everyone's logins through it are slowed: the address's checks run one at a time, each after a wait of up to 5 seconds, and a caller whose check has waited its turn for 30 seconds goes ahead alongside the others. So a login through the proxy is answered within about 35 seconds however many guesses are queued, and is not refused because of the address. ENiGMA½ logs a warning the first time an address goes over its budget; if that address is your proxy, add it to `trustedProxies`. Note that the same list decides whose `X-Forwarded-For` header is believed when a server has `proxied` set (see [Trusted Proxies](../servers/loginservers/websocket.md#trusted-proxies)), so only list proxies you run. The web terminal and the REST API see the real caller's address behind an HTTP proxy that sets `X-Forwarded-For`, when `proxied` is set.

### Password Hashing and `UV_THREADPOOL_SIZE`
Checking a password is deliberately slow (PBKDF2), and it runs on Node.js's libuv thread pool, which file access, compression (zlib) and DNS lookups share. TLS does not use the pool. So that logins cannot fill the pool, only a few password checks run at once board-wide: half the pool, but no more than one fewer than the number of CPUs, and always at least one. With the default pool of 4 threads that is 2 on a machine with 3 or more CPUs, and 1 on a machine with 2. Further checks wait their turn, those from addresses within their budget first, and addresses take turns, with signups, password changes and logins through a shared address getting every other turn. That is fair until more than 256 addresses each have a check waiting; past that, each new arrival pushes out the latest one before it, so the checks that got in first keep their turn and the rest are turned away. When 256 checks are already waiting, the newest check of the address with the most waiting fails at once (Busy), except that while signups and shared-address logins fill more than half the queue, a new one of those is what fails, and an address with nothing waiting takes the newest one's place. A caller turned away sees an ordinary failed login, which does not count toward `disconnect` or the account lock. So under a flood a login can be turned away, though not because of its address.

The one-at-a-time rule has a limit, by design: a check that has waited its turn for 30 seconds goes ahead anyway, so that nobody sharing an address with an attacker waits much longer than that. An address with many connections open (N of them) can therefore still get roughly N/35 password checks a second, spread over accounts. Each account still locks after `lockAccount` failures, and the board-wide limit above caps the hashing whatever the number of connections.

On a busy board you can give the pool more threads by setting the environment variable `UV_THREADPOOL_SIZE` before starting ENiGMA½, e.g. `UV_THREADPOOL_SIZE=8 ./main.js`. The number of password checks run at once grows with it.

## Two-Factor Authentication via One-Time Password
Enabling Two-Factor Authentication via One-Time-Password (2FA/OTP) on an account adds an extra layer of security ("_something a user has_") in addition to their password ("_something a user knows_"). Providing 2FA/OTP to your users has some prerequisites:
* [A configured email gateway](../configuration/email.md) such that the system can send out emails.
* One or more secure servers enabled such as [SSH](../servers/loginservers/ssh.md) or secure [WebSockets](../servers/loginservers/websocket.md) (that is, WebSockets over a secure connection such as TLS).
* The [web server](../servers/contentservers/web-server.md) enabled and exposed over TLS (HTTPS).

:::note
For WebSockets and the web server, ENiGMA½ _may_ listen on insecure channels if behind a secure web proxy. A proxy that is not on the same host, in a container or on the LAN must be listed in `trustedProxies`: see [Trusted Proxies](../servers/loginservers/websocket.md#trusted-proxies).
:::

### User Registration Flow
Due to the nature of 2FA/OTP, even if enabled on your system, users must opt-in and enable this feature on their account. Users must also have a valid email address such that a registration link can be sent to them. To opt-in, users must enable the option, which will cause the system to email them a registration link. Following the link provides the following:

1. A secret for manual entry into a OTP device.
2. If applicable, a scannable QR code for easy device entry (e.g. Google Authenticator)
3. A confirmation prompt in which the user must enter a OTP code. If entered correctly, this validates everything is set up properly and 2FA/OTP will be enabled for the account. Backup codes will also be provided at this time. Future logins will now prompt the user for their OTP after they enter their standard password.

:::caution
Serving 2FA/OTP registration links over insecure (HTTP) can expose secrets intended for the user and is **highly** discouraged!
:::

:::note
+ops can also manually enable or disable 2FA/OTP for a user using [oputil](../admin/oputil.md), but this is generally discouraged.
:::

#### Failed Codes and Account Lock
A wrong one-time password or backup code counts toward `users.failedLogin` just as a wrong password does: after `disconnect` failures the caller is disconnected, and after `lockAccount` failed logins in a row (passwords and codes together) the account is locked. While it is locked, the code prompt answers "locked" whatever is entered, without checking it. For an account with 2FA/OTP, the failed login count, and a lock that has run out (`autoUnlockMinutes`), are cleared only once the code checks out, not by the password alone. An email password reset leaves the count and any lock of such an account as they are, since it proves nothing about the second factor; the lock runs out as usual, or the sysop can clear it with `./oputil.js user activate USERNAME`.

Each code is good once. A time-based code (TOTP, Google Authenticator) is valid for its 30 second time step, but once one has been accepted for an account, a code for that step or an earlier one is refused, as [RFC 6238 section 5.2](https://tools.ietf.org/html/rfc6238#section-5.2) asks; such a code counts as a wrong one. The code that confirms a 2FA registration counts as used. One exception: if the step last accepted is ahead of the server's clock (the clock ran fast and was set back), a right code is refused without counting as a failed login, and a warning is logged, until the clock catches up; backup codes still work meanwhile. Backup codes are used up when used.

#### Recovery
In the situation that a user loses their 2FA/OTP device (such as a lost phone with Google Auth), there are some options:
* Utilize one of their backup codes.
* Contact the SysOp.

:::caution
There is no way for a user to disable 2FA/OTP without first fully logging in! This is by design as a security measure.
:::

### ACS Checks
Various places throughout the system that implement [ACS](../configuration/acs.md) can make 2FA specific checks:
* `AR#`: Current users **required** authentication factor. `AR2` for example means 2FA/OTP is required for this user.
* `AF#`: Current users **active** authentication factor. `AF2` means the user is authenticated with some sort of 2FA (such as One-Time-Password).

See [ACS](../configuration/acs.md) for more information.

#### Example
The following example illustrates using an `AR` ACS check to require applicable users to go through an additional 2FA/OTP process during login:

```hjson
login: {
    art: USERLOG
    next: [
        {
            //  users with AR2+ must first pass 2FA/OTP
            acs: AR2
            next: loginTwoFactorAuthOTP
        }
        {
            //  everyone else skips ahead
            next: fullLoginSequenceLoginArt
        }
    ]
    // ...
}
```

## Token login

Token login limits a board to people who hold a token of an ERC-721 collection (an NFT). With it on, a login is complete only once both are true:

1. The account's **login wallet** has signed for this login.
2. That wallet **holds the account's token now**, or its owner has delegated the token to it with [delegate.xyz](https://delegate.xyz).

This is in addition to the password or SSH key, and to 2FA/OTP if the account has it.

:::caution
While it is on, nobody gets in without a token except members of `exemptGroups`. That includes everyone when a setting is missing, the menu entry is missing, or no Ethereum node answers. Keep the sysop exempt, and give that account [2FA](#two-factor-authentication-via-one-time-password), because a password is all it needs otherwise.
:::

### What callers see

The board shows a QR code and an address. The caller opens it in a browser with a wallet, or in a wallet's own browser on a phone, checks that the page shows the same code as the terminal, and signs. The page then shows a four digit number to type at the terminal. Signing is free and is not a transaction.

* **An account without a wallet** is asked for the number of a token first, and is linked to it and to the wallet that signs. This needs a secure connection (SSH, or a WebSocket over TLS).
* **New users** show their token before they get the application form. The first account on a new board does not have to.
* **Each token** can have one account, so the board has at most as many members as the collection has tokens.
* **During a session** the token is checked every `recheckMinutes`. If it has gone, the caller is told and disconnected. A node that does not answer ends no session.

#### Remembered terminals

Over SSH, the board can offer to remember the caller's terminal, so that later logins need neither password nor phone. The text the wallet signs then also approves the SSH key the terminal just offered, by its fingerprint. For `rememberKeyDays` that key logs in by itself, and the board only asks the chain whether the wallet still holds the token. 2FA/OTP is still asked for if the account has it.

Logging in this way is safer than signing each time: an SSH login is a signature over that one connection, and a fake board cannot pass it on. Remembering a terminal is the moment to be careful. Somebody who gets a holder to sign on a fake board could have a key of their own approved, and log in with it until it runs out. So the page and the wallet both show the key's fingerprint, and the board says so when terminals can do without the wallet: at each login with the wallet, and to a remembered terminal when another was added since it last called. Lower `rememberKeyDays` to shorten the time, or set it to `0`.

Accounts that need no token (`exemptGroups`) cannot have remembered terminals.

It needs a client that offers an SSH key. OpenSSH does if there is one, and SyncTERM makes one of its own. Users can see and forget their terminals with the `TOKEN` main menu command. Changing the wallet forgets them all. A key stored as the account's SSH public key in the usual way takes the place of the password only, not of the wallet.

#### Buying and selling

An account belongs to its wallet, not to the token. Whoever buys a token does not get the seller's account, even with the password. The buyer links the token to an account of their own, and the seller can log in again once they hold another token. A wallet or token can be changed with the `TOKEN` main menu command, which asks for the password.

### Token first

By default the password comes first and the token second, so anyone can reach a password prompt and guess at it. With `proofFirst: true` the order is the other way round: **nobody is asked for a username or password until they have shown a token.**

1. A caller who picks login is asked for the number of a token, and a wallet that holds it signs, as above.
2. The board finds the account that wallet logs in to, and says whose it is.
3. The login form comes next, with that name filled in. Only that account's password is looked at on this connection, whatever name is typed.

A wallet that holds a token but has no account yet is told so, and can go on to the application with what it has just shown. A password sent before a token is refused without the account being read, so it says nothing about the account and does not count toward locking it.

What changes besides the order:

* **Over SSH no password is checked.** A caller is let in with any username, and whatever password their client sends is not read. They start at the menu a telnet caller starts at, pick login, and show a token. A terminal the wallet has approved still logs in at once with its key, if the SSH username is the account's. Public keys that log in to nothing do not count as failed attempts.
* **Accounts that need no token (`exemptGroups`) log in with an SSH public key only.** They have no token to show, so they never reach a password prompt. Set the key from the board's own machine before switching this on: `./oputil.js user import-ssh-key USERNAME KEYFILE`. 2FA/OTP is still asked for if the account has it.
* **The REST API and NNTP take no password logins at all,** for any account.
* **The first account of a new board** is made without a token, as before, and is logged in on the connection that made it. Give it an SSH key before it logs off.
* **On telnet** only the wallet already on file for a token's account can sign. A token that has no account yet has to be shown over a secure connection the first time, as before.

Boards need no menu change for this: any menu that submits to `@systemMethod:login` is treated as a login form. Callers let in over SSH without a login start at `loginServers.ssh.firstMenuNotLoggedIn`, or at `loginServers.telnet.firstMenu` when that is empty.

### Configuration

```hjson
users: {
    tokenLogin: {
        enabled: true
        chainId: 1
        contract: "0x..."
        rpcUrls: [
            "@environment:ETH_RPC_1"
            "@environment:ETH_RPC_2"
            "@environment:ETH_RPC_3"
        ]
    }
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `false` | Requires a token to log in. |
| `chainId` | `1` | Chain the collection is on (1 is Ethereum mainnet). A node on another chain is not used. |
| `contract` | `""` | Address of the ERC-721 contract. |
| `rpcUrls` | `[]` | JSON-RPC URLs of Ethereum nodes. They must use `https`, except for a node on the same machine. |
| `delegateRegistry` | delegate.xyz v2 | Registry used for delegated tokens. Empty accepts only the wallet that holds the token. |
| `exemptGroups` | `[ "sysops" ]` | Groups that log in without a token. The first account counts as a member of `sysops`. |
| `proofFirst` | `false` | The token before the password: see [Token first](#token-first). |
| `recheckMinutes` | `15` | How often a session is checked. |
| `rememberKeyDays` | `90` | How long an approved SSH key can log in. `0` never offers to remember one, and stops those approved from working. |
| `tiers` | not set | Gives callers a tier for [ACS](acs.md): see [Token tiers](#token-tiers). |

With two or more nodes, two have to agree on every answer. Use three from different providers: then one can be down, or wrong, without anyone noticing. A node decides only who holds a token. It cannot let anyone into somebody else's account, except where that account's wallet is a smart contract, whose signatures only the chain can check.

Callers sign on a page of the board's [web server](../servers/contentservers/web-server.md), so it has to be enabled and reachable at an `https` address. Behind a reverse proxy, set `contentServers.web.overrideUrlPrefix` to that address, and `contentServers.web.proxied: true` so that rate limits are per visitor rather than for everyone together.

### Token tiers

The collection's contract can also rank its tokens, for areas only some holders may enter. Name a view that takes a token ID and gives its tier, lower being rarer, and the range of token IDs:

```hjson
users: {
    tokenLogin: {
        tiers: {
            function: "levelOf(uint256)"
            firstTokenId: 1
            lastTokenId: 100
        }
    }
}
```

A caller's tier is the lowest tier among all the tokens of the range their wallet holds, itself or through a delegation that gives all rights. It is worked out when a login completes and at every recheck, so a token bought or sold during a session counts from the next check. The ACS check `TK`*n* passes for a tier of *n* or lower: an area with `read: "TK2"` is open to tiers 0, 1 and 2, and hidden from everyone else.

```hjson
messageConferences: {
    vault: {
        areas: {
            rare: {
                name: Rare
                acs: { read: "TK0 | GM[sysops]", write: "TK0 | GM[sysops]" }
            }
        }
    }
}
```

* Every token of the range is asked its owner, in JSON-RPC batches of 100 calls. Use nodes that accept batches; a range is at most 10000 tokens.
* A token's tier is read once and kept, so the view's answer must not change. A token whose call reverts (before a reveal, say) has no tier yet, and is asked again at the next check.
* Members of `exemptGroups` who log in without a token have no tier. Give them access with `GM[...]`, as above.
* If the nodes cannot be asked, a login goes on without a tier, and a session keeps the one it had.
* A tier belongs to the session: NNTP and the REST API never pass `TK`.

### What it does not cover

* **NNTP and the REST API** have no way to show a token. Logins, API keys and refresh tokens are refused for accounts that need one; access tokens already issued run out within 15 minutes. With `proofFirst`, password logins there are refused for every account.
* **Password guessing,** unless `proofFirst` is on. Without it, the password is asked before the token, on every server.
* **Areas made public** through NNTP, Gopher or the web can still be read without logging in.
* **Telnet is not encrypted.** The login is safe from being replayed, but somebody on the way can still read or take over the session. Require a secure connection (`SC`) for anything that matters.
* **The first login of an account that has no wallet yet** needs only its password, its 2FA code if it has one, and any token. Enable token login before giving out accounts, or have existing users log in soon after.
* **A holder who is tricked while logging in.** A fake board, or a copy of the signing page, can pass on what the holder does as they do it and get in as them. Callers should check the address of the page, and stop if their wallet warns that the message is for another site.
* **Sessions already open** when token login is switched on are not checked. Restart the board, or disconnect them.

### Lost wallets

`./oputil.js user remove-identity USERNAME eip155:1/erc721:0x...` removes the wallet, the token and all remembered terminals from an account. Its next login links new ones. `./oputil.js user info USERNAME` shows both the issuer to give and the wallet.

New installations receive the menu entries automatically. Existing boards must copy them, as described in [Upgrading](../admin/upgrading.md).

## World ID verification

World ID verification lets a logged-in user prove that their account belongs to a verified person. A successful verification links the World identity to the account and adds the account to a group, which you can use in [ACS](acs.md) rules such as `GM[humans]`. Verification does not change how the user logs in.

The feature is disabled by default. To enable it, register an OpenID Connect client in [World's portal](https://auth.world.org/portal), then configure the client in `config.hjson`:

```hjson
users: {
    worldId: {
        enabled: true
        issuer: "https://auth.world.org"
        clientId: "your-client-id"
        clientSecret: "@environment:WORLD_ID_CLIENT_SECRET"
        clientAuthMethod: client_secret_basic
        acceptedClasses: [ "orb", "orb-face" ]
        verifiedGroup: humans
        startLimit: {
            windowMs: 600000
            maxRequests: 3
        }
    }
}
```

Registration requires an eligible Google account and may not be available for every account or environment. Register an HTTPS redirect URI even though the terminal flow does not use redirects, and choose either `client_secret_basic` or `client_secret_post`: the authentication method cannot be changed after registration. The client secret can use the `@environment:` or `@file:` directives described above. For testing, use the sandbox issuer `https://sandbox.auth.world.org` with a client registered for that environment.

`acceptedClasses` controls which World assurance classes can verify an account:

* `orb`: Orb verification, or an eligible passkey on an Orb-verified account.
* `orb-face`: Orb verification with a fresh face check.
* `selfie`: Selfie Check, or an eligible passkey on a Selfie-Check-verified account.
* `selfie-face`: Selfie Check with a fresh face check.

Only the two Orb classes are accepted by default. World states that Selfie Check does not provide a strict one-person-one-account guarantee, so do not accept `selfie` or `selfie-face` where that guarantee matters.

`verifiedGroup` is granted when the identity is linked and removed whenever that link is removed. `startLimit` limits each account to `maxRequests` verification starts per `windowMs`; a board-wide delay is also observed when World returns HTTP 429 with `Retry-After`.

The **Verify with World ID** main-menu command is available only over a secure connection. The screen displays a short code and an address to open on the user's phone, with a QR code when the terminal is large enough. Users should approve only a code they started themselves. Removing verification from the same screen requires the account password again; a wrong password counts toward the failed-login lock.

New installations receive the menu entries automatically. Existing boards must copy the World ID command and menus from `misc/menu_templates/main.in.hjson` into their own menu configuration, as described in [Upgrading](../admin/upgrading.md).
