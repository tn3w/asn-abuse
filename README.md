# asn-abuse

Auto-updated TSV of abuse contacts for every delegated ASN.

For full IP lookups (location, ASN, operator, abuse reputation) see
[iplore](https://github.com/tn3w/iplore).

**[Download abuse-contacts.tsv](https://github.com/tn3w/asn-abuse/releases/latest/download/abuse-contacts.tsv)**

```tsv
asn	abuse_email
13335	abuse@cloudflare.com
15169	network-abuse@google.com
3320	abuse@telekom.de
```

About 106,000 of ~124,000 delegated ASNs (~86%), IPv4 and IPv6.
Rebuilt every Monday. The RIPE database names the contact of about a third of all ASNs.
For the rest, the [Abusix](https://abusix.com/contact-db/) contact zone is asked about the
address blocks that the holder of the ASN holds itself. Holders without own blocks are judged
by what they announce, but never get the mailbox of another holder.
Mailboxes on domains that no longer exist are left out.

Build it yourself with `python3 main.py`, std library only, about a minute.
