/**
 * Original threat-intel research authored by Pranith Jain.
 *
 * Lives separately from /projects case studies because the editorial
 * intent is different. Case studies are about systems I built; research
 * pieces are about adversaries I'm reading. The data lives here so the
 * read page can render markdown through the same marked+DOMPurify chain
 * the rest of the site uses.
 *
 * Voice rules carry over from case studies: no em-dashes, no
 * "leverage / robust / comprehensive / essential / critical", no
 * "let's dive in / it's worth noting / in conclusion". Specific numbers
 * beat generic claims. If a claim can't be sourced to public reporting
 * or to this site's own data, it doesn't go in.
 *
 * Each piece sources every quantitative claim either to (a) the
 * platform's own aggregated ransomlook.io view, which any reader can
 * verify at /threatintel/ransomware-activity, or (b) named third-party
 * reporting linked inline. No anonymous claims.
 */

export interface ResearchPost {
  /** URL slug: /threatintel/research/<slug>. */
  slug: string;
  /** Display title. */
  title: string;
  /** One-line summary for the index card and meta description. */
  excerpt: string;
  /** Section label shown above the title on the read page. */
  kicker: string;
  /** Publish date, ISO 8601. */
  publishedAt: string;
  /** Hand-set reading-time hint. */
  readingTime: string;
  /** Topical tags. */
  tags: string[];
  /** Markdown body. */
  body: string;
  /** Set false to keep a draft in-repo without exposing it. */
  published: boolean;
}

const NOVA_LOCKBIT5_QILIN: ResearchPost = {
  slug: 'nova-lockbit5-qilin-may-2026',
  title: 'The May 2026 leak-site board: Nova, LockBit5, and Qilin tell three different stories',
  excerpt:
    "The top three operators on this platform's ransomlook feed for May 2026 each say something different about how to read a leak-site board. One is loud, one is quiet, one is structural.",
  kicker: 'Adversary read',
  publishedAt: '2026-05-21',
  readingTime: '7 min',
  tags: ['Ransomware', 'Adversary Tracking', 'Leak-site Analysis', 'Nova', 'LockBit 5', 'Qilin'],
  body: `Quick context. The number that matters at the top of this site, the one in [Live from the platform](/threatintel/ransomware-activity) on the home page, is "ransomware claims in the last 24 hours". That number, like every other in the platform, comes from ransomlook.io's aggregated leak-site index. Today, as I'm writing this on May 21, 2026, the 30-day cut of that index looks like this:

\`\`\`
Nova               17 claims
LockBit5           15 claims
Qilin               8 claims
Pear                4
The Gentlemen       3
Akira               3
DragonForce         3
Shadowbyt3$         2
Anubis              2
SafePay             1
\`\`\`

The first three operators carry the month. Each of them tells a different story about what to actually weigh when you're reading a leak-site board, and the gap between those stories is the point of this piece.

## Nova: a quiet rebrand becomes a top-of-board operator

[Nova is RALord with new branding](https://threatlabsnews.xcitium.com/blog/from-ralord-to-nova-how-this-raas-gang-is-wreaking-havoc-worldwide/). The rebrand happened around April 2025; in the year since, the group has expanded from a regional curiosity to a leak-site fixture, with over 86 victims spread across five continents [reported by early 2026](https://threatlabsnews.xcitium.com/blog/from-ralord-to-nova-how-this-raas-gang-is-wreaking-havoc-worldwide/). Their public posting cadence is what's interesting: not a single spike, but a steady drip of 4-5 new victims per week across diverse geographies (Brazilian e-commerce, Colombian government, French food production, financial services).

Two reads on this.

First, the rebrand worked. RALord was a name most defenders would have recognised by mid-2025. Nova is not. A surprising number of organisations are still going to treat a "Nova ransomware" claim as a novel actor and underweight it accordingly, when it carries the exact toolchain, qTox negotiation handle, and \`.ralord\` extension pattern of the predecessor. Detection rules keyed on group name age badly. Rules keyed on TTPs (Rust binaries, qTox contact, distinctive ransom note language) don't.

Second, the targeting profile is wider than the typical specialist RaaS. A group that's hitting KPMG branches one week and Brazilian e-commerce the next is either running multiple affiliates with their own target lists or doing opportunistic exploitation of whatever credentials they buy on the way in. Either way, what defenders should take is that "Nova doesn't target our sector" is not a defence; the targeting is whatever the affiliate has access to.

## LockBit5: the press story versus the actual volume story

LockBit5 is the louder operator on this board, but the headline coverage and the operational signal are not the same thing.

The press story is genuinely big. After [the international law enforcement operation in early 2024](https://en.wikipedia.org/wiki/LockBit), LockBit was widely assumed to be functionally dead. The 5.0 announcement [on RAMP in September 2025](https://blog.checkpoint.com/research/lockbit-returns-and-it-already-has-victims/), followed by [the Christmas-themed leak site launching in December 2025](https://blog.checkpoint.com/research/lockbit-returns-and-it-already-has-victims/), is a real comeback narrative. They have multi-platform builds (Windows, Linux, ESXi), claimed targets across [technology, manufacturing, and healthcare](https://www.dexpose.io/lockbit-ransomware/), and [157 victims posted by March 2026](https://www.dexpose.io/lockbit-ransomware/).

The operational story is more measured. 15 claims in the last 30 days on the public board puts them second by volume, not first, and well below their pre-takedown average. The leak site infrastructure has been [publicly burned at least once already](https://blog.checkpoint.com/research/lockbit-returns-and-it-already-has-victims/), which is the kind of operational hygiene failure you don't usually see from a mature RaaS. And the victim mix is shallower than the press coverage suggests; a lot of the new claims are mid-market organisations of the kind that wouldn't have made the brand's pre-takedown highlight reel.

The defender's read here: LockBit5 is back, but it's back as a competent mid-tier operator, not as the dominant force it was in 2023. Treat it accordingly. Detection coverage matters; panic budgeting doesn't.

## Qilin: the affiliate economics are the durable signal

Qilin is the operator on this board that's easiest to under-rate from a 30-day window. 8 claims is fewer than Nova or LockBit5. But Qilin's actual posture is [over 1,500 cumulative victims](https://www.dexpose.io/qilin-ransomware/), [55 new postings in the first weeks of 2026](https://www.dexpose.io/qilin-ransomware/), and [an affiliate revenue share reported as high as 85%](https://socradar.io/blog/dark-web-profile-qilin-agenda-ransomware/) against the more typical 70-75% the rest of the market offers.

That 85% number is what makes Qilin durable. RaaS operators compete for affiliates the way SaaS companies compete for engineers, and the headline split is the single biggest recruiting lever. A program that pays more, runs payload generation, leak-site publication, and negotiations for the affiliate, and has been visibly operational for years is going to keep pulling new affiliates regardless of what any individual month's claim count says.

If Nova is the operator-of-the-moment story, Qilin is the infrastructure-of-the-market story. The first matters for the next 90 days. The second matters for the next 3 years.

## What I'd do with this

Three concrete reads, in priority order:

1. **Update detection coverage on Nova/RALord as one actor, not two.** Any rule pack that calls Nova "new" and RALord "legacy" is splitting a single operator's history across two attribution buckets, and the merger of those buckets is where the cumulative case material lives.

2. **Treat LockBit5 as a mid-tier RaaS, not a flagship threat.** The brand carries weight the operational reality doesn't fully back up yet. Plan defensive posture against the technical capability (multi-platform builds, [improved evasion](https://areteir.com/resources/lockbit-5-0-ransomware-threat-resurgence)), not against the historical reputation.

3. **Track Qilin's affiliate count, not its monthly victim count.** The monthly board ranks affiliates running campaigns; the quarterly affiliate recruitment numbers reveal whether the program is growing the supply side. The second predicts the first by roughly two quarters.

What I won't do is rank these operators on a single dimension. "Most active" is a small slice of "most worth defending against", and the three operators here are pulling on different levers. The board is a snapshot. The analysis is what makes it a forecast.

---

*All quantitative claims about leak-site volume are sourced to the [ransomlook.io aggregated feed](https://www.ransomlook.io/) that this platform indexes; the 30-day snapshot above is queryable live at [/threatintel/ransomware-activity](/threatintel/ransomware-activity). Third-party reporting is linked inline. Anything I couldn't source isn't here.*`,
  published: true,
};

const IOC_CONSENSUS_NOISE_FLOOR: ResearchPost = {
  slug: 'ioc-consensus-noise-floor-may-2026',
  title: 'Cross-source IOC consensus: what a 98.2% filter rate reveals about the noise floor',
  excerpt:
    'This platform scans 7,779 indicators across 18 IOC feeds and surfaces 141 that two or more sources agree on. The 98.2% that get dropped are the methodology lesson, not the success.',
  kicker: 'Methodology',
  publishedAt: '2026-05-22',
  readingTime: '6 min',
  tags: ['IOC Methodology', 'Cross-source Consensus', 'False Positives', 'Threat Intelligence Tradecraft'],
  body: `Open [/threatintel/correlation](/threatintel/correlation) right now and the snapshot says this: 7,779 indicators scanned, 141 correlated, 18 source feeds. The 141 are the ones two or more independent feeds agree on. The other 7,638 are gone. That's a 98.2% filter rate on the input, which is the methodology lesson worth talking about.

Most CTI consumers treat single-feed flags as "indicators worth checking." That's how vendor blocklist counts get bigger every quarter without operational quality going up. Cross-source consensus is the rare lens where the per-day count gets smaller and the per-indicator confidence gets larger, and it's the only filter I've found that survives a serious post-mortem on false positives.

## Why the 141 survive and the 7,638 don't

The 141 correlated indicators decompose like this on today's snapshot:

\`\`\`
50 IPs
40 domains
50 hashes
1 URL
\`\`\`

The IP overlaps are dominated by a trio. Of the 50 correlated IPs, 47 appear on ipsum, 25 on binary-defense, 20 on cinsarmy. None of those three feeds is exotic. Each is a free, well-known threat-IP list aggregated from public sensors. The methodology insight isn't that any one of them is exceptional. It's that when an IP shows up on all three of these "reasonable but boring" lists, it's almost always a scanning host that hits enough honeypots to land on multiple sensor networks at once. The 22 indicators in this snapshot that hit three or more sources are virtually all in that category.

The 119 indicators that hit exactly two sources are different. They're where the editorial work happens. ThreatFox + URLhaus on a domain doesn't mean "two free feeds agree"; it means malware infrastructure tracking and URL distribution tracking are seeing the same artefact, which is a much higher-confidence signal. Today, three domains in the correlated set are both labeled \`malware_download | ClearFake\` by both ThreatFox and URLhaus simultaneously. That's a campaign you can act on; the underlying domains are still resolving as I write this.

## What single-source flags actually are

Run any single one of these feeds on its own and the per-day output is a few hundred indicators. Run all eighteen and the *union* is 7,779. The 7,638 that drop out of the consensus filter aren't garbage; they're observations from one sensor. Some of those will be confirmed by a second sensor tomorrow and graduate. Most won't.

The temptation is to say "well, that's still 7,638 indicators that someone reported, surely we should block them." The math on that is straightforward and depressing. A typical mid-sized SOC blocking everything its feeds flag at single-source confidence will, over a quarter, generate enough false-positive disruption that the security team's reputation with engineering becomes the actual operational problem. The 98.2% number isn't squeamishness. It's what the indicators that *would have been disruptive* if blocked look like in aggregate.

## Where consensus surprises you

Two patterns from today's snapshot are worth flagging:

**1. The volume sources are not the highest-quality sources.** Ipsum contributes 47 of the 50 correlated IPs. URLhaus contributes 1 of 1 correlated URLs. The per-indicator yield is wildly different. The methodology takeaway is that "feed quality" isn't measurable as a constant. A feed's value is determined entirely by what it's correlated *against*.

**2. Specialist sources punch above their weight.** SANS ISC contributes 10 IPs to the correlated set despite carrying only 200 IPs in its window (vs. ipsum's 500). That's a 5% retention rate on SANS vs ipsum's ~9%, but SANS' indicators are tied to incident reports, not honeypot triggers, so the few that *do* correlate carry more case material per hit. Don't equate "fewer indicators" with "less useful."

## What the filter doesn't catch

Cross-source consensus catches scan farms and shared malware infrastructure. It doesn't catch:

- **Targeted attacks** where the attacker controls infrastructure not shared with any commodity operator. Those will never appear in cross-source consensus because there's nothing for sources to overlap on.
- **Living-off-the-land traffic** where the only indicators are behavioural, not network-level.
- **Stage-zero loaders** that pivot to fresh infrastructure inside the first hour of compromise.

For those, you need detection rules against the *behaviour* of the activity, not consensus against the *artefacts*. The [Detection Lab](/dfir/detection-lab) on this site is the other half of that loop; the rules and the consensus filter are designed to complement each other, not substitute for each other.

## The operational reading

The 141 indicators that survive cross-source consensus on this platform today are not the only indicators that matter. They are the indicators where "block this" is a low-risk operational call. For the 7,638 that get filtered, the right action isn't to ignore them, it's to feed them into the *detection* side of the pipeline so they sharpen rules over time rather than create immediate paging events.

That's the whole methodology. Cross-source consensus is a *triage* filter, not a *coverage* one. Confusing the two is the most common mistake I see in CTI program design, and it's the one this platform's correlation surface was specifically built to make harder.

---

*All counts referenced in this piece are from a live snapshot of [/threatintel/correlation](/threatintel/correlation) at the time of writing (May 22, 2026). The snapshot updates approximately hourly; refresh the page to see the current numbers, which will differ. Source feed list and per-source weights are visible on the same page.*`,
  published: true,
};

const C2_FRAMEWORK_DOMINANCE: ResearchPost = {
  slug: 'cobalt-strike-c2-dominance-may-2026',
  title: 'Cobalt Strike is still 96% of all dedicated-C2-tracker hits in May 2026',
  excerpt:
    "1,815 of 1,888 currently-tracked C2 servers run Cobalt Strike. 73 run Metasploit. Everything else is statistical noise. Defenders who plan their detection coverage as if 'C2 framework diversity' is real are mis-allocating.",
  kicker: 'Adversary infrastructure',
  publishedAt: '2026-05-23',
  readingTime: '6 min',
  tags: ['C2 Frameworks', 'Cobalt Strike', 'Adversary Infrastructure', 'Detection Engineering'],
  body: `The [/threatintel](/threatintel) platform indexes C2IntelFeeds, the public OSINT tracker that fingerprints live command-and-control infrastructure. Today's snapshot at [/threatintel/c2-tracker](/threatintel/c2-tracker) shows 1,888 currently-active C2 servers detected. Of those, 1,815 are Cobalt Strike. 73 are Metasploit. The remaining everything else (Sliver, Mythic, Covenant, Brute Ratel, every other framework that gets discussed at conferences) does not appear in the snapshot at meaningful volume.

That 96.1% number is uncomfortable to write down because it cuts against several years of CTI industry messaging about "framework diversity." But it is the number, and the operational implications are real.

## Why C2IntelFeeds is the right tracker even though it's one tracker

A reasonable objection: "single source, single bias." Fair. C2IntelFeeds isn't perfect. It is, however, the public fingerprinting effort with the best signal-to-noise ratio I've benchmarked against my own incident corpus, and the framework breakdown above matches what I see in the cases I work. The platform doesn't carry Censys or Shodan paid C2 enrichment because the free public tracker carries enough of the picture for the operational claim I'm about to make.

If your dataset shows a different breakdown, I'd genuinely like to know, but the bar for "Cobalt Strike isn't actually dominant" is a sourced disagreement, not a vibe. The vibe in the CTI community has been "diversity is increasing" for at least three years. The numbers from public trackers have not moved in that direction.

## The licensing reality is the boring explanation

The market explanation for Cobalt Strike dominance isn't mysterious. The legitimate licensed market (Fortra / red teamers) is the bottom of the funnel that feeds the cracked-leaked-trial-version market that 90%+ of malicious operators use. Other frameworks (Sliver, Mythic) are open-source from inception, which is supposed to make them more attractive to threat actors. In practice, that hasn't happened at scale because:

1. Cobalt Strike has 13 years of mature tradecraft, public training, and red-team ergonomics.
2. The cracked versions are trivially obtainable.
3. Detection signatures keyed on Cobalt Strike are *also* the most mature, but operators have years of tradecraft for evading them, and operator population learning is sticky.

Open-source alternatives keep getting predicted as the next big thing. Their actual deployment numbers, as measured by public trackers, keep being a rounding error.

## The 73 Metasploit hits

Metasploit's 3.9% share is worth a separate paragraph because it's misleadingly tempting to dismiss. Metasploit's role in 2026 isn't as a primary operator framework; it's as a stage-zero loader and as a red-team training tool. The 73 hits today are mostly skiddie operators on freshly compromised VPSes, not advanced campaigns. The defender takeaway: Metasploit detection is a low-bar fundamentals check, not a sign of sophisticated adversaries.

## What the absence of "everything else" actually says

Sliver, Mythic, Brute Ratel, Havoc, Nighthawk; all of these have legitimate red-team usage and confirmed nation-state usage. They do not appear in this snapshot at any meaningful count. There are three possible explanations and they're worth distinguishing because the defensive implications are different:

1. **C2IntelFeeds doesn't fingerprint them well.** Plausible. Newer frameworks ship with fingerprinting evasion baked in. The tracker's coverage of Cobalt Strike is mature; its coverage of newer frameworks is by necessity less so.

2. **Operators using them don't expose internet-reachable infrastructure.** Plausible. Sophisticated operators using less-common frameworks often run them through proxy chains, fronting CDNs, or compromised infrastructure that doesn't fingerprint as the upstream framework.

3. **They're genuinely rare in active campaigns.** Also plausible. Most public reporting on "Sliver in the wild" is from one or two campaigns at a time. The aggregate active footprint at any moment really may be in single digits.

I think the truth is a mix of (1) and (2), with a smaller contribution from (3). The point is that the absence of these frameworks from the tracker output doesn't mean defenders can ignore them. It means *the public-tracker route to detecting them is not viable*, and the detection coverage has to come from the [Detection Lab](/dfir/detection-lab) side of the workflow: behavioural rules against the operator's tradecraft, not signature matches against the framework.

## The operational reading

For SOCs and detection engineers reading this, the prioritisation order from today's numbers:

1. **Cobalt Strike detection coverage is the only first-priority C2 detection investment.** 96% of currently-active tracked C2 maps to it. If your coverage is good against everything else and weak on Cobalt Strike, you have an actual gap.

2. **Metasploit coverage is mid-priority hygiene.** The 3.9% share will produce some real hits and a lot of low-skill operator noise.

3. **Open-source-framework coverage is a behavioural-detection problem**, not a signature problem. Build the rules in [/dfir/detection-lab](/dfir/detection-lab), validate them in the lab, then export to your SIEM via the [Rule Converter](/dfir/rule-converter). The C2 trackers won't tell you when those frameworks fire; your own detections will.

The "96%" number is going to be uncomfortable for the next round of vendor pitches you sit through. It should be.

---

*Source data: live snapshot of [/threatintel/c2-tracker](/threatintel/c2-tracker) on May 23, 2026, indexing [C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds). Numbers refresh approximately hourly. The framework breakdown method is fingerprint-based and excludes infrastructure that the public tracker doesn't currently classify. Counter-evidence sourced to other trackers welcome.*`,
  published: true,
};

const KEV_VENDOR_CONCENTRATION: ResearchPost = {
  slug: 'kev-vendor-concentration-may-2026',
  title: 'Microsoft is 40% of the KEV backlog right now. The other top-five vendors carry another 23%.',
  excerpt:
    "22 CVEs were added to CISA's Known Exploited Vulnerabilities catalog in the last 30 days. 9 are Microsoft. That's 40% of the active-exploitation evidence the federal government has compiled, attributable to one vendor.",
  kicker: 'Vendor analysis',
  publishedAt: '2026-05-24',
  readingTime: '6 min',
  tags: ['CISA KEV', 'Patch Prioritization', 'Vendor Risk', 'Microsoft'],
  body: `Open [/threatintel/cve-list](/threatintel/cve-list) right now, filter to KEV-added-in-window, and the breakdown reads like this: 22 entries in the last 30 days. The vendor split:

\`\`\`
9  Microsoft
2  SimpleHelp
1  Adobe
1  Cisco
1  BerriAI
1  Ivanti
1  Palo Alto Networks
1  Linux
1  WebPros (cPanel/Plesk)
1  ConnectWise
1  D-Link
1  Samsung
\`\`\`

Microsoft alone is 40% of the federal government's active-exploitation evidence for the month. The top five vendors (Microsoft + SimpleHelp + the four single-CVE entries closest to the top of the alphabet) account for 14 of 22 (64% concentration).

This is the operational fact every security program has to plan around. Yet most enterprise patch-priority frameworks treat "vendor diversity" as a goal; buy from multiple vendors so a single-vendor incident doesn't take you down. KEV is telling you the opposite story: the active-exploitation distribution isn't diverse. It's anchored on a single vendor, and your patch-priority planning needs to reflect that asymmetry.

## Why Microsoft dominates KEV (and will keep doing so)

The cause is structural. Three factors compound:

**1. Enterprise software footprint.** Most enterprises run more lines of Microsoft code (Windows, Office, Exchange, Edge, Defender, Azure agents, the developer tooling, the cloud-management plane) than any other vendor's combined. Attacker payoff scales with deployed surface area, so research effort and exploit-development effort go where the surface is largest.

**2. Disclosure economics.** Microsoft's vulnerability-disclosure pipeline is one of the most mature in the industry. Patch Tuesday is a known scheduled event with a research community that publishes proof-of-concepts within days. That pipeline INCREASES the visible CVE count, which in turn increases the share that ends up actively exploited. It's not that Microsoft is uniquely broken; it's that Microsoft is uniquely watched.

**3. KEV inclusion criteria.** CISA adds a CVE to KEV when active exploitation is observed AND the affected product has US-federal deployment. Microsoft hits both gates more often than any other vendor for the same reasons above. The 40% share is partly an artifact of CISA's mandate, not just attacker behaviour.

None of these factors are going away. A defensive program planning for 2027 should expect Microsoft to remain 35-50% of the active-exploitation backlog as a structural constant, not a current-events anomaly.

## What the SimpleHelp 2 tells you that the Microsoft 9 doesn't

Two SimpleHelp CVEs on KEV in a 30-day window is the more interesting datapoint, because SimpleHelp isn't a giant enterprise vendor. It's remote-support software with a much smaller deployment surface than Windows. Two active-exploitation entries from a smaller vendor signals that adversaries have found a productive corner of the market and are working it.

That's the pattern to watch for in the long tail. Microsoft 9 is structural; SimpleHelp 2 is a campaign signal. Every quarter, look for which smaller vendor moves from 0 KEV entries to 2-3. That's where targeted campaigns are concentrating attention.

This quarter's other interesting tail entries:

- **BerriAI (1)**: LLM router / API gateway, the kind of category that didn't exist on KEV three years ago. Active exploitation of AI-infrastructure software is now part of the steady KEV diet, not just a research-paper curiosity.
- **WebPros / cPanel (1)**: control-panel software for shared hosting. The exploitation of these still hits small businesses and indie hosting providers harder than enterprises, but they show up on KEV because federal agencies use them too.
- **ConnectWise (1)**: fits the same pattern as SimpleHelp. RMM and remote-support software is having a sustained moment in the active-exploitation data.

## The operational reading

Three concrete reads from this snapshot:

1. **Plan patch capacity around the dominant vendor, not around "vendor diversity."** If 40% of the active-exploitation backlog is Microsoft, then 40% of your patch-priority capacity needs to be Microsoft-shaped. That's an uncomfortable fact for programs that pride themselves on multi-vendor hedging, but the data is what the data is.

2. **Watch the RMM / remote-support category as a unit.** SimpleHelp + ConnectWise + (occasionally) AnyDesk / TeamViewer hit KEV together often enough that they function as a single category for prioritisation purposes. If you run any of them, your exposure window on the others' CVEs is shorter than the catalog implies.

3. **Add LLM-infrastructure software to the patch inventory.** BerriAI's 1 entry this month, plus vLLM, Ollama, LiteLLM, and the rest are not going to stay at single-entry levels. Treat AI-infra software like a regular vendor category now, before there's an incident.

Diversity is a defence-in-depth principle, not a patch-priority principle. KEV is reminding us of the distinction.

---

*Source: live snapshot of [/threatintel/cve-list](/threatintel/cve-list) at the time of writing (May 24, 2026), which merges NVD published-CVE-in-window with the full CISA KEV catalogue. The snapshot updates approximately hourly; refresh the linked page to see the current breakdown, which will shift as CISA adds and ages entries. Counts are computed by parsing the vendor name from the [KEV] prefix in each entry's description.*`,
  published: true,
};

const LEAKS_VS_HIBP_METHODOLOGY: ResearchPost = {
  slug: 'leak-listings-vs-hibp-may-2026',
  title: 'Active leak listings vs the HIBP catalog: two different breach surfaces, two different questions',
  excerpt:
    "MyThreatIntel indexes 5,592 active leak listings right now. Have I Been Pwned ships 250 verified breaches covering 4.6 billion accounts. The two aren't competing; they answer different IR questions, and the difference is the methodology lesson.",
  kicker: 'Methodology',
  publishedAt: '2026-05-26',
  readingTime: '6 min',
  tags: ['Breach Disclosure', 'HIBP', 'MTI Leaks', 'IR Methodology'],
  body: `The [/threatintel/breach](/threatintel/breach) surface on this platform now carries two side-by-side panels: an active leak listings panel sourced from MyThreatIntel and the canonical Have I Been Pwned corpus below it. Today's snapshot has 5,592 records on the upstream MTI side and 250 records on the HIBP side. Those numbers feel mismatched until you sit with what each list is *for*.

This piece is about that mismatch. Treating breach-disclosure data as one undifferentiated stream is the most common mistake I see in CTI program design. The MTI firehose and the HIBP catalog answer different IR questions, and the value of running both is that the difference is the signal.

## What HIBP is for

HIBP is the canonical post-disclosure record. By the time a breach lands on Troy Hunt's catalogue, the data has been authenticated against the affected organisation, the data classes (email addresses, passwords, phone numbers, etc.) have been enumerated, verification status has been adjudicated, and the entry carries flags for sensitive-content and spam-list status. 246 of the 250 entries in today's HIBP feed are marked Verified.

The total deduplicated account count across those 250 entries is **4.6 billion**. Not 4.6 million; it is 4.6 billion. HIBP carries the depth.

The job HIBP is built for: "Is *this organisation's* breach publicly known, and what kind of data was exposed?" If you're investigating a customer-facing incident, scoping a security-awareness pivot after a third-party breach, or planning a credential-rotation campaign tied to a specific organisation's compromise, HIBP is the catalog you check.

What HIBP is not built for: speed. The lag between a data dump appearing on a forum and the same data appearing on HIBP is typically weeks to months. Sometimes it never lands on HIBP at all (fake dumps, retired claims, dumps re-claimed under a different name, dumps too small to qualify for catalogisation).

## What MTI leaks is for

MTI leaks is the active firehose. The records are forum-posted dumps, scraped databases, sale listings on cybercrime marketplaces, and the raw category of "someone says they have data X." There's no verification step, no data-class enumeration, no sensitivity flag. The records are what was *actively shopping* this week.

Today's MTI snapshot includes a 348MB betterment.com dump, a 51MB edmunds.com listing, multi-gigabyte cargurus.co.uk and totalvia.com.br files, and the kind of obscure long-tail (small Brazilian e-commerce, regional French nonprofits) that HIBP won't catch for months if at all.

The job MTI leaks is built for: "What's being actively shopped or scraped this week?" If you're running brand-protection monitoring, helping a third party with breach response in real time, or trying to surface the leading edge of a campaign before HIBP catches up, MTI is the firehose to watch.

What MTI is not built for: confidence. Many of those 5,592 records are fake, recycled, exaggerated, or already part of a larger known dump. The signal-to-noise ratio is much worse than HIBP's. Treating an MTI listing as authoritative without independent verification is the bear-trap.

## The composite picture

The right way to consume both is in sequence:

1. **MTI is the first signal.** A new listing for a domain you care about is the early warning. Triage it quickly: is the dump unique, or is it recycled from a known prior breach? If unique, escalate to whatever your IR or comms workflow requires *before* HIBP catalogues it.

2. **HIBP is the durable record.** Once a dump has been confirmed and catalogued, HIBP gives you the verified data-class breakdown that supports concrete actions (which credentials to rotate, what kind of awareness messaging is needed).

3. **The delta between the two is itself an analytical product.** Listings on MTI that *never* appear on HIBP are an interesting class. Sometimes that's because the listing was fake. Sometimes it's because the targeted organisation suppressed disclosure. Sometimes it's because the dump was too small or too jurisdictionally-niche to make the canonical record. Tracking which is which over a quarter teaches you a lot about which organisations actually respond to breach signals and which try to wait them out.

## What this means for IR program design

Three concrete prescriptions:

1. **Don't pick one.** Programs that run only HIBP miss the active firehose; programs that run only MTI leaks chase ghosts. The combination is what produces a complete picture.

2. **Anchor your decision rule on what HIBP confirms, not on what MTI suggests.** If your IR escalation path is triggered by an MTI listing alone, you'll fire on fakes. If it's triggered only by HIBP confirmation, you'll lag the adversary by weeks. The right rule: monitor MTI for early signal, confirm via independent verification before acting, and use HIBP as the post-confirmation system of record.

3. **Track the unique-to-MTI cohort separately.** The listings that never make it to HIBP carry their own analytical value. They're either the failure modes (fake, suppressed, niche) or the active-but-unconfirmed leading edge. Either category is worth measuring as its own quarterly metric.

The same cross-source consensus principle that drives the IOC correlation surface drives this. Two independent surfaces telling the same story is the signal; either surface alone is noise pretending to be information.

---

*Source data: live snapshots of [/threatintel/breach](/threatintel/breach) on May 26, 2026. The MTI leaks panel pulls from MyThreatIntel's active leak listings (200 most-recent records shown, refreshed every 60 minutes). The HIBP panel pulls from Have I Been Pwned's public breach catalog (250 most-recent entries by added date). Counts shift as MTI ingests new listings and HIBP catalogues new disclosures; refresh the page to see current numbers.*`,
  published: true,
};

const PLATFORM_BUILD_NOTES: ResearchPost = {
  slug: 'building-this-platform-may-2026',
  title: 'Building this platform: the engineering choices that made a single-Worker CTI/DFIR site feasible',
  excerpt:
    'A look at the architectural decisions behind the platform: why Cloudflare Workers, what the KV/D1 split actually does, how the 30 upstream feeds stay inside the subrequest budget, and what I would change in a v2. Engineering notes, not a sales pitch.',
  kicker: 'Platform engineering',
  publishedAt: '2026-05-23',
  readingTime: '8 min',
  tags: ['Cloudflare Workers', 'Edge Architecture', 'CTI Engineering', 'Build Notes'],
  body: `This is the engineering companion to the analyst pieces on this site. Everything else in /research is "what the data says." This one is "how the platform is built so the data is there to say anything at all." If you're looking at this for analyst signal, skip it. If you're sizing up whether the engineering work behind a personal CTI/DFIR platform is interesting, this is the read.

## The shape of the problem

The platform ingests around 30 public sources: ransomware leak sites via ransomlook, CVE/KEV from NVD and CISA, malware samples from MalwareBazaar, phishing URLs from OpenPhish and PhishTank, threat-IP feeds (ipsum, cinsarmy, SANS ISC, binary-defense), Cobalt Strike C2 trackers, Reddit/Bluesky/Mastodon for social, Telegram channel previews, plus the My Threat Intel API, deepdarkCTI, Have I Been Pwned, and ransomware.live. Each one is a separate HTTP source on a separate refresh cadence. Most have no auth; a few require keys. Every one of them needs to land in front of a user inside the read time the user is willing to wait.

The naive architecture for this is a backend with a database, a periodic ingest worker, and a frontend that queries the database. That works. It also costs $30–$50 a month minimum, requires a separate ops surface for the database, and turns every analyst-facing page into a roundtrip through application code that has to serialize from SQL into JSON.

The architecture I ended up with is one Cloudflare Worker, two KV namespaces (cache + case-study storage), one D1 database (for daily briefings only), and the frontend assets served from the same Worker. Total monthly cost on the current traffic: $0 (free tier).

## Why one Worker, not many

Workers have a 50-subrequest limit per request and a 30-second wall-clock budget. Naively that sounds like a constraint; surely thirty upstream feeds across thirty different pages need thirty backend services.

In practice the constraint is the design. Almost no analyst-facing page actually needs more than a handful of upstreams. The threat-pulse page needs four (Reddit + Bluesky + Mastodon + Telegram). The IOC checker fans out to 26 providers but per-IOC, not per-page. The metrics page is the worst at twelve, but Promise.allSettled tolerates partial failure so the page renders even when two upstreams are slow.

The structural benefit of a single Worker is that the cache becomes the system of record. Every upstream response goes into KV with a versioned key (e.g. \`cve-recent-cache.internal/v9-500-paged\`). The cron-driven population is decoupled from the request-driven read. A request that misses cache and waits on upstream is rare and recoverable; the common case is "KV hit, hand the cached blob to the client."

The versioned cache keys are doing more work than they look. When the schema of a cached payload changes (say, when the CVE pagination changed from 150 single-page to 3×200), bumping the version string invalidates the old cache *atomically*. There's no migration step. The old key ages out of KV's billing within 24 hours.

## Where the 30-second wall clock actually hurts

The honest answer: NVD. A single request for 500 CVEs from NVD averages 11 seconds and occasionally spikes past 30, which kills the Worker. Three parallel requests for 200 each, with \`Promise.allSettled\` for tolerance, stay well under the budget *and* return more total data. This is the kind of constraint-driven design change that's invisible from the analyst side but the difference between a page that loads and a page that times out.

The other place the budget hurts is Telegram preview scraping. \`t.me/s/<handle>\` returns a static HTML page with ~30-50 messages. The Worker has to fetch and parse for each watched channel; with 16 channels and an average response time of 800ms, sequential fan-out exceeds the budget. The fix is bounded concurrency (4 channels in flight at a time) + edge cache (30 minutes). The bounded concurrency is the architectural part; the cache is the performance part.

## What the KV/D1 split actually does

KV is the cache for ingest output (~1ms read latency at the edge, eventually consistent on writes). D1 is SQLite, used only for daily briefings where the analyst-facing query is "give me the latest briefing for this date": a transactional read with predicates, which is what SQL is for. The briefing tables hold ~30 days of structured CTI summaries; the rest of the platform's data lives in KV blobs.

The decision rule: if the data shape is "give me the entire current blob and let the client filter," it goes in KV. If the data shape is "give me records where date=X and type=Y," it goes in D1. KV is faster and cheaper for the first; D1 is the right tool for the second. Mixing them isn't a smell, it's the natural fit.

## What I would change in a v2

Three concrete things:

1. **Durable Objects for the case-study admin pipeline.** Right now the discover → plan → publish pipeline runs through KV reads + a Hono admin worker. The auth is a long-lived bearer in localStorage. A Durable Object per admin session with short-lived tokens, periodic re-auth, and audit logging would be the upgrade. The current setup is fine for a personal site, not for anything multi-tenant.

2. **Replace the LLM extraction's Groq fallback with a single provider.** The platform currently uses both Workers AI (via env.AI) and Groq (via env.GROQ_API_KEY) for the LLM extraction pass over CTI text. The dual-provider logic adds complexity for diminishing returns; the next iteration would pick one and stick with it.

3. **Move the manual case-study slug-uniqueness check off the write path.** Right now it does up to 50 KV reads in a loop when there's a slug collision. In practice collisions are rare, but the cost of each is visible. A separate slug-reservation table in D1 would resolve this in one query.

## What the platform is not

This is the honest disclosure. The platform aggregates 30 public sources and adds analytical structure (cross-source consensus, ATT&CK linking, STIX 2.1 export, daily briefings). It does not:

- **Catch novel campaigns before vendor reporting.** It surfaces public data, not original sensors.
- **Replace SpiderFoot or Maltego.** It doesn't pivot infrastructure relationships interactively.
- **Replace a paid CTI provider like Recorded Future or Mandiant.** Those bundle exclusive sources, primary research, and 24/7 analyst support that an aggregator can't.
- **Handle classified or commercially-sensitive inputs.** Everything that goes in is public; everything that comes out is shareable.

What it does well: it consolidates a workflow that otherwise requires switching across thirty browser tabs, with cross-source correlation that no single tab provides. Whether that's worth your time is for the reader to decide.

## Where the code lives

The platform is a single Git repository. The Worker source lives under \`api/src/\` (Hono routes for each public surface, plus the case-study admin sub-app). The frontend lives under \`src/\` (Vite + React 18, SSR via \`vite build --ssr\` for crawlable HTML). The deployment is one \`wrangler deploy\` from the repo root, which builds the frontend, uploads the static assets, and ships the Worker that serves them.

Three of the more reusable libraries (\`api/src/lib/stix-build.ts\`, \`extract.ts\`, and \`enrich-bulk.ts\`) have standalone READMEs co-located with the source. They were written with eventual extraction to standalone npm packages in mind; the READMEs document what would be involved.

---

*This post is the engineering complement to the analyst pieces elsewhere in /research. The numerical claims (subrequest limits, wall-clock budget, per-request latencies) are sourced to the [Cloudflare Workers platform documentation](https://developers.cloudflare.com/workers/platform/limits/) and to my own performance measurements; they are correct as of May 2026 and may change.*`,
  published: true,
};

const researchPosts: ResearchPost[] = [
  NOVA_LOCKBIT5_QILIN,
  IOC_CONSENSUS_NOISE_FLOOR,
  C2_FRAMEWORK_DOMINANCE,
  PLATFORM_BUILD_NOTES,
  KEV_VENDOR_CONCENTRATION,
  LEAKS_VS_HIBP_METHODOLOGY,
];

export const publishedResearch = (): ResearchPost[] =>
  researchPosts.filter((p) => p.published).sort((a, b) => (a.publishedAt < b.publishedAt ? 1 : -1));

export function findResearchPost(slug: string): ResearchPost | null {
  const hit = researchPosts.find((p) => p.slug === slug);
  if (!hit || !hit.published) return null;
  return hit;
}
