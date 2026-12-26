package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// command is one thing this binary does, or a noun that groups several.
//
// A command with verbs is a noun: `meshp device list` runs the verb, and the noun has no run
// of its own. Everything else runs directly. Noun then verb and no deeper, which is the
// grammar ADR-0032 settles on.
type command struct {
	name string
	// args summarises what is typed after the name — positional arguments, and a flag that
	// must be given — shown in usage lines. A noun's is made from its verbs rather than
	// written down.
	args string
	// help is the one line shown wherever commands are listed.
	help string
	// about is what --help says before the usage line: what the command does and what it
	// needs, in plain sentences. Paragraphs are separated by a blank line and wrapped when
	// printed; one whose lines are indented is printed as it stands.
	about string
	run   func(context.Context, []string) error
	verbs []command
}

// commands is every command meshp has. It is the only list of them: main dispatches from it,
// and the top-level help, each command's --help, the usage line a command prints when its
// arguments are wrong and the shell completions are all generated from it, so none of them
// can disagree with what runs. Adding a noun or a verb is one entry here.
//
// That is the point. This help used to advertise ten nouns and about thirty-seven verbs —
// `device list`, `acl edit`, `token revoke` — none of which existed, each answering "not
// implemented yet" when anybody took it up. A help text is a promise, and one that lists
// what somebody intends to build makes the gap invisible by describing it as closed
// (ADR-0032 §4). What is coming is in the decision records and in issues, which is where a
// roadmap belongs.
var commands []command

// The table is assigned here rather than where it is declared because the commands it lists
// read it: each one's flags print their help from it. Initialising it in its declaration would
// make it depend on itself, which Go refuses as an initialisation cycle.
func init() {
	commands = []command{
		{
			name: "login",
			args: "--control-url <url>",
			help: "Authenticate against a control plane",
			about: "Signs you in to a control plane and keeps an API token on this machine, so " +
				"that the commands acting on a network, or on the people and devices in one, can " +
				"run without signing in each time.\n\n" +
				"It asks for your email and password, uses them once to mint a token named after " +
				"this machine, and keeps only the token, in a file only you can read. A password " +
				"on disk could not be taken away without changing it everywhere; a token can be " +
				"revoked on its own.\n\n" +
				"A script has nobody to type a password, so it passes a token it already holds " +
				"with --token instead. --control-url is the control plane's address, such as " +
				"https://control.example.com, and MESHP_CONTROL_URL sets it too.",
			run: cmdLogin,
		},
		{
			name: "logout",
			help: "Forget the credential here, and offer to revoke it",
			about: "Forgets the API token this machine signed in with. That part always happens, " +
				"and needs no network.\n\n" +
				"The token itself stays valid on the control plane until it expires. Revoking it " +
				"there needs your password, because a token may not revoke itself, so logout " +
				"offers to do it when there is a terminal to ask on. --local skips the offer.",
			run: cmdLogout,
		},
		{
			name: "join",
			args: "<token>",
			help: "Enrol this device into a network",
			about: "Enrols this device into a network, with an enrolment token an administrator " +
				"created for it. --control-url names the control plane the token came from.\n\n" +
				"meshpd does the work: it generates this device's keys, registers it with the " +
				"control plane and brings up the tunnel. The keys never leave meshpd, which is why " +
				"this asks the daemon rather than doing it here, and why it needs sudo — meshpd's " +
				"socket is owner-only unless it was started with --socket-group.\n\n" +
				"It returns once the device is registered. 'meshp status' says whether the tunnel " +
				"came up, and which relay it reaches other devices through.",
			run: cmdJoin,
		},
		{
			name: "set-control-url",
			args: "<url>",
			help: "Point this device at its control plane's new address",
			about: "Points this device at the address its control plane has moved to. Use it when " +
				"the move was not announced to devices, or this one was off while it was.\n\n" +
				"meshpd opens an authenticated session at the new address before it writes anything " +
				"down. If that fails nothing changes, and it says why. If it succeeds the device " +
				"reconnects there, and its tunnels are not interrupted.\n\n" +
				"It has to be the same control plane somewhere else, not a different one: joining " +
				"another network is 'meshp join'. A device in networks on more than one control " +
				"plane says which with --network, using an id 'meshp status' shows. Needs sudo, " +
				"like everything that changes what meshpd is doing.",
			run: cmdSetControlURL,
		},
		{
			name: "up",
			help: "Bring the tunnel up",
			about: "Puts this device back on the mesh after 'meshp down'.\n\n" +
				"meshpd brings its sessions back up in the background, so this returns before " +
				"they have connected; 'meshp status' says whether they did. Needs sudo, like " +
				"everything that changes what meshpd is doing.",
			run: cmdUp,
		},
		{
			name: "down",
			help: "Take the tunnel down",
			about: "Takes this device off the mesh until 'meshp up' puts it back, and it stays " +
				"off across a reboot.\n\n" +
				"Traffic goes back to this machine's ordinary network, including anything that " +
				"was going through a full tunnel. The block that stops traffic leaking when a " +
				"tunnel fails is lifted as well, because this is somebody asking for their network " +
				"back rather than a tunnel failing. Needs sudo.",
			run: cmdDown,
		},
		{
			name: "status",
			// It used to promise "peers and active routes", and it shows no routes.
			help: "Show this device's networks, sessions, tunnels and relay",
			about: "Shows what meshpd is doing on this device: the networks it is in, whether each " +
				"has a live session with its control plane, whether its tunnel is up, its " +
				"addresses, and the relay it reaches other devices through.\n\n" +
				"A session and a tunnel are separate lines on purpose. A connected session means " +
				"configuration is arriving; it says nothing about whether traffic can flow.\n\n" +
				"--json prints what meshpd reported instead, as JSON, for scripts and monitoring. " +
				"Parse that rather than this layout, which is written for people and will change. " +
				"If meshpd cannot be asked, nothing is printed to stdout and it exits non-zero.\n\n" +
				"Needs sudo, because meshpd's socket is owner-only unless it was started with " +
				"--socket-group.",
			run: cmdStatus,
		},
		{
			name: "doctor",
			// It used to say "Collect a diagnostic bundle for a bug report", which it has never
			// done.
			help: "Explain what meshp is doing to this machine's network",
			about: "Explains what meshp is doing to this machine's network, and whether meshp is " +
				"the reason something cannot connect.\n\n" +
				"It contacts nothing over the network, so it works on a machine that cannot reach " +
				"anything, which is the case it exists for. It reads the kernel first, then asks " +
				"meshpd, and says which of these is true: meshp is not interfering with this " +
				"machine's traffic; meshp is sending everything through its tunnel, on purpose; " +
				"or this machine is refusing traffic and meshpd is not running to undo it. In that " +
				"last case it prints the exact commands that undo it on this machine, because " +
				"whoever is reading cannot look them up.\n\n" +
				"It exits non-zero only in that last case. A working full tunnel refuses traffic " +
				"too, and that is not a fault.\n\n" +
				"--json prints the findings as one object instead, for a fleet to alert on, and " +
				"exits the same way. Its field names will not change. Alert on \"diagnosis\", " +
				"which is one of:\n\n" +
				diagnosisList() + "\n\n" +
				"Run it with sudo. meshpd's socket is owner-only, and without sudo doctor is " +
				"refused an answer and reports meshpd as not running.",
			run: cmdDoctor,
		},
		{
			name: "device",
			help: "List the devices in a network, look at one, take one out, or erase it",
			about: "The devices in a network, as its control plane sees them.\n\n" +
				"Every verb acts on the network chosen with 'meshp network use', or on the only " +
				"one this account can see; --network names another. Sign in with 'meshp login' " +
				"first.",
			verbs: []command{
				{
					name: "list",
					help: "List the devices in a network, including revoked ones",
					about: "Lists every device in the network with its address, state and id. " +
						"Revoked devices are listed too, so that you can check one really is out.",
					run: cmdDeviceList,
				},
				{
					name: "show",
					args: "<name|id>",
					help: "Show whether a device is connected and current, and what is wrong",
					about: "Shows one device: whether it is connected, whether it has applied the " +
						"network's latest configuration, anything it reported it could not apply, " +
						"and the route groups it carries.\n\n" +
						"Name the device by its name or its id. A name two devices share is " +
						"refused rather than guessed at.",
					run: cmdDeviceShow,
				},
				{
					name: "revoke",
					args: "<name|id>",
					help: "Take a device out of a network; it must enrol again to come back",
					about: "Takes a device out of one network. Every other device in it is told to " +
						"drop the device's key straight away, and the device has to enrol again, " +
						"with a new token, to come back.\n\n" +
						"Name the device by its name or its id. A name two devices share is " +
						"refused rather than guessed at. It asks before revoking unless --yes is " +
						"given, and a script with no terminal must give it.",
					run: cmdDeviceRevoke,
				},
				{
					name: "forget",
					args: "<name|id>",
					help: "Erase a device, its keys and its memberships in every network",
					about: "Erases a device: its keys, and its memberships in every network of the " +
						"organisation, not only the one it was found in. It cannot be undone, and " +
						"the audit trail is all that is left of it.\n\n" +
						"It asks first unless --yes is given.",
					run: cmdDeviceForget,
				},
			},
		},
		{
			name: "network",
			help: "See the networks this account reaches, and choose which one commands act on",
			about: "The networks this account can see, and which of them the other commands act " +
				"on.\n\n" +
				"That choice is kept on this machine, beside your credential, rather than on the " +
				"control plane: two people signed in to the same control plane are each working " +
				"on their own. Sign in with 'meshp login' first.",
			verbs: []command{
				{
					name: "list",
					help: "List the networks this account can see, marking the one in use",
					about: "Lists every network this account can see, with its name and how many " +
						"devices are active in it. The one commands act on is marked with *.",
					run: cmdNetworkList,
				},
				{
					name: "show",
					args: "[<name>]",
					help: "Show a network's state version, devices, faults and routes",
					about: "Shows one network: its state version, how many devices it has, how many " +
						"faults the control plane sees in it, and the routes its devices carry. " +
						"With no name, the network in use.",
					run: cmdNetworkShow,
				},
				{
					name: "use",
					args: "[<name>]",
					help: "Choose the network commands act on, or show which one is",
					about: "Chooses the network the other commands act on when they are not given " +
						"--network. The name is checked before it is kept, so a typo fails here " +
						"rather than on the next command.\n\n" +
						"With no name it prints the current choice. --clear forgets it, and " +
						"commands go back to asking whenever this account can see more than one " +
						"network.",
					run: cmdNetworkUse,
				},
				{
					name: "create",
					args: "<slug> --pool <prefixes>",
					help: "Create a network in your organisation",
					about: "Creates a network in your organisation. The slug is its short name, the " +
						"one other commands take.\n\n" +
						"--pool is required. It is the range devices in this network are given " +
						"addresses from, and choosing one is choosing what they will collide with " +
						"elsewhere, so it is not picked for you. Give several as a comma-separated " +
						"list, such as 100.90.0.0/16,fd7c:6d65:7368::/48.",
					run: cmdNetworkCreate,
				},
			},
		},
		{
			name: "acl",
			help: "Read and publish a network's access policy",
			about: "A network's access policy: which devices may reach which, and on what.\n\n" +
				"A network with no policy lets every device reach every other. A policy is " +
				"published as a whole document, and before anything is sent it is parsed here, " +
				"shown as a difference from what is live, and confirmed. Sign in with 'meshp " +
				"login' first.",
			verbs: []command{
				{
					name: "show",
					help: "Print the policy in force",
					about: "Prints the policy in force as JSON on stdout, so that 'meshp acl show > " +
						"policy.json' gives a file to edit and apply. Which version it is, and " +
						"when it was published, go to stderr.",
					run: cmdACLShow,
				},
				{
					name: "edit",
					help: "Edit the policy in your editor, then publish it",
					about: "Opens the policy in force in your editor — MESHP_EDITOR, VISUAL or " +
						"EDITOR, in that order — and publishes what you save, after showing the " +
						"change and asking. Saving it unchanged publishes nothing.\n\n" +
						"A network with no policy starts from one that allows everything, written " +
						"out, so that the line to narrow is in front of you.",
					run: cmdACLEdit,
				},
				{
					name: "test",
					args: "<device>",
					help: "Show the packet filter a device would enforce",
					about: "Shows the packet filter one device would enforce, in addresses rather " +
						"than in the policy's own terms: what the policy turns into for that " +
						"device. Nothing is published.\n\n" +
						"With --file it tests that document instead of the one in force, which is " +
						"how to see what a change would do before publishing it.",
					run: cmdACLTest,
				},
				{
					name: "apply",
					args: "<file>",
					help: "Publish a policy from a file",
					about: "Publishes the policy in a file. It is parsed here first, the difference " +
						"from what is live is shown, and it asks before publishing unless --yes " +
						"is given.",
					run: cmdACLApply,
				},
				{
					name: "versions",
					help: "List every version of the policy, marking the one in force",
					about: "Lists every version of the network's policy with the time it was " +
						"published. The one in force is marked with *.",
					run: cmdACLVersions,
				},
			},
		},
		{
			name: "dns",
			help: "The names an administrator writes down, beyond the ones devices resolve",
			about: "Names an administrator adds to a network, beyond the names of its devices, " +
				"which resolve on their own: db.hq.meshp.internal pointing at whichever machine " +
				"is the database this month. Every device is told about a change straight away.\n\n" +
				"Sign in with 'meshp login' first.",
			verbs: []command{
				{
					name: "list",
					help: "List the names, fully qualified",
					about: "Lists the network's names, fully qualified, with their type, value and " +
						"time to live. --ids adds each record's id, which 'meshp dns remove' takes " +
						"when one name carries several records.",
					run: cmdDNSList,
				},
				{
					name: "add",
					args: "<name> <value>",
					help: "Add a name",
					about: "Adds a name to the network. The name is the short form — db rather than " +
						"db.hq.meshp.internal — and the value is an address, or another name for a " +
						"CNAME. The type is A unless --type says AAAA or CNAME.",
					run: cmdDNSAdd,
				},
				{
					name: "remove",
					args: "<name|id>",
					help: "Remove a name",
					about: "Removes a name. It takes the short form, the fully qualified one, or a " +
						"record's id. A name carrying several records is refused rather than " +
						"guessed at, and 'meshp dns list --ids' shows the ids. It asks first " +
						"unless --yes is given.",
					run: cmdDNSRemove,
				},
			},
		},
		{
			name: "token",
			help: "API tokens you hold, which is what 'meshp login' mints",
			about: "The API tokens you hold: what 'meshp login' mints, and what a script uses to " +
				"act as you. Not the enrolment tokens devices join with.\n\n" +
				"Every verb here asks for your password. The control plane will not let a token " +
				"manage tokens, because a token that could mint another would survive its own " +
				"revocation.",
			verbs: []command{
				{
					name: "list",
					help: "List your tokens, marking the one this machine signed in with",
					about: "Lists your API tokens with their scope, when each was last used, and " +
						"when it expires. The one this machine signed in with is marked with *.",
					run: cmdTokenList,
				},
				{
					name: "create",
					args: "<name>",
					help: "Mint a token and print it, once",
					about: "Mints a token carrying the permissions you hold, and prints it to stdout " +
						"and nothing else, so that 'meshp token create ci > token' leaves the " +
						"secret in a file. It is shown this once; the control plane keeps only a " +
						"hash.",
					run: cmdTokenCreate,
				},
				{
					name: "revoke",
					args: "<name|id>",
					help: "Revoke a token; anything using it stops working",
					about: "Revokes one of your tokens, by name or id, and anything using it stops " +
						"working straight away. Revoking the one this machine signed in with signs " +
						"you out here too. It asks first unless --yes is given.",
					run: cmdTokenRevoke,
				},
			},
		},
		{
			name: "user",
			help: "The people in your organisation: add them, suspend them, set their passwords",
			about: "The accounts that can sign in to this control plane, in your organisation.\n\n" +
				"Nothing is emailed, because a control plane need not have a mail server: an " +
				"account is made with a password you choose and hand over. People are named by " +
				"their email address. Sign in with 'meshp login' first.",
			verbs: []command{
				{
					name: "list",
					help: "List everyone in the organisation, and whether they can sign in",
					about: "Lists every account in your organisation, and whether each can sign in or " +
						"is suspended.",
					run: cmdUserList,
				},
				{
					name: "show",
					args: "<email>",
					help: "Show one person and the roles they hold",
					about: "Shows one person, and every role they hold with where it applies: across " +
						"the organisation, or in one network.",
					run: cmdUserShow,
				},
				{
					name: "create",
					args: "<email>",
					help: "Make an account, with a password you give them",
					about: "Makes an account. It asks for the password twice on a terminal, or reads " +
						"one line from a pipe; there is no flag for it, because a flag stays in " +
						"shell history.\n\n" +
						"Without --role the control plane decides, and it decides administrator, or " +
						"owner for the first person in an organisation. Name a role to give less. " +
						"'meshp role list' shows them.",
					run: cmdUserCreate,
				},
				{
					name: "suspend",
					args: "<email>",
					help: "Stop somebody signing in, and end their sessions",
					about: "Stops somebody signing in. Every session they hold ends now, and their API " +
						"tokens are refused until they are let back in. It asks first unless --yes " +
						"is given.",
					run: cmdUserSuspend,
				},
				{
					name:  "unsuspend",
					args:  "<email>",
					help:  "Let a suspended person sign in again",
					about: "Lets a suspended person sign in again. Their API tokens work again too.",
					run:   cmdUserUnsuspend,
				},
				{
					name: "password",
					args: "[<email>]",
					help: "Set somebody's password, or change your own",
					about: "With an email address, sets that person's password, which is how a " +
						"forgotten one is replaced. With none, changes your own, and asks for the " +
						"current one first.\n\n" +
						"Every session the person holds ends. API tokens are not sessions and keep " +
						"working; 'meshp token' manages yours.",
					run: cmdUserPassword,
				},
				{
					name: "remove",
					args: "<email>",
					help: "Delete an account; its audit trail stays",
					about: "Deletes an account. The person can no longer sign in, their API tokens stop " +
						"working, and the audit trail keeps what they did.\n\n" +
						"The address cannot be given to a new account here afterwards, because that " +
						"would attach the trail to somebody else. It asks first unless --yes is " +
						"given.",
					run: cmdUserRemove,
				},
			},
		},
		{
			name: "role",
			help: "What people may do: the roles there are, and who holds which",
			about: "What people may do. A role is a set of permissions, granted to a person across " +
				"the whole organisation or in one network.\n\n" +
				"Sign in with 'meshp login' first.",
			verbs: []command{
				{
					name:  "list",
					help:  "List the roles this organisation can grant",
					about: "Lists the roles your organisation can grant, including any it defined itself.",
					run:   cmdRoleList,
				},
				{
					name: "show",
					args: "<role>",
					help: "Show what one role allows, permission by permission",
					about: "Shows what one role allows, permission by permission, and which of those " +
						"apply when the role is granted in only one network.",
					run: cmdRoleShow,
				},
				{
					name: "grant",
					args: "<role> <email>",
					help: "Give somebody a role, everywhere or in one network",
					about: "Gives somebody a role across the whole organisation, or in one network with " +
						"--network.\n\n" +
						"The network chosen with 'meshp network use' is not used here. How far a " +
						"permission reaches is only ever what this command says.",
					run: cmdRoleGrant,
				},
				{
					name: "revoke",
					args: "<role> <email>",
					help: "Take a role away from somebody",
					about: "Takes a role away, from the person's next request on. Without --network it " +
						"is the organisation-wide grant that goes; one held in a single network goes " +
						"only when that network is named. It asks first unless --yes is given.",
					run: cmdRoleRevoke,
				},
			},
		},
		{
			name: "route-group",
			help: "Prefixes and the devices that carry them; an exit is one of kind egress",
			about: "Route groups: a set of address prefixes, and the devices offering to carry " +
				"traffic for them. An office network behind a gateway is one, and so is an exit, " +
				"which is a route group of kind egress.\n\n" +
				"Every device in the network is offered every group, and picks among a group's " +
				"devices by their priority and health.\n\n" +
				"Every verb acts on the network chosen with 'meshp network use', or on the only " +
				"one this account can see; --network names another. Sign in with 'meshp login' " +
				"first.",
			verbs: []command{
				{
					name: "list",
					help: "List what each route group in a network carries",
					about: "Lists the network's route groups, with the kind of each, what it carries, and " +
						"how devices choose among the ones offering to carry it.",
					run: cmdRouteGroupList,
				},
				{
					name: "show",
					args: "<group>",
					help: "Show one group: its policy, the devices carrying it and their health",
					about: "Shows one route group: what it carries, how devices choose among the ones " +
						"offering it, and each of those with its priority, state and health.",
					run: cmdRouteGroupShow,
				},
				{
					name: "create",
					args: "<slug>",
					help: "Create a group of prefixes for devices to carry, or an exit",
					about: "Creates a route group. Say what it carries: --prefix with a comma-separated " +
						"list, such as 192.168.10.0/24, or --kind egress for an exit, which takes " +
						"all of every device's internet traffic.\n\n" +
						"Nothing carries it until 'meshp route-group advertise' offers a device.",
					run: cmdRouteGroupCreate,
				},
				{
					name: "delete",
					args: "<group>",
					help: "Remove a group, and every offer to carry it",
					about: "Removes a route group. Every device stops routing what it carried through " +
						"the mesh, and every offer to carry it goes too. It asks first unless --yes " +
						"is given.",
					run: cmdRouteGroupDelete,
				},
				{
					name: "advertise",
					args: "<group> <device>",
					help: "Offer a device to carry a group, or change how it is offered",
					about: "Offers a device to carry a route group. A lower --priority is preferred, " +
						"and devices at the same priority share the traffic by --weight.\n\n" +
						"For a device already offered, only the flags you give change; the rest stay " +
						"as they are.",
					run: cmdRouteGroupAdvertise,
				},
				{
					name: "withdraw",
					args: "<group> <device>",
					help: "Stop a device carrying a group",
					about: "Stops a device carrying a route group. Devices routing through it move to " +
						"another, if there is one; if it was the last, nothing carries the group until " +
						"another is offered. It asks first unless --yes is given.",
					run: cmdRouteGroupWithdraw,
				},
				{
					name: "drain",
					args: "<group> <device>",
					help: "Let a device keep the traffic it has and take no more",
					about: "Stops a device being newly chosen to carry a route group. Devices already " +
						"using it go on using it: nothing is moved, so this alone does not make it " +
						"safe to switch off.",
					run: cmdRouteGroupDrain,
				},
				{
					name: "undrain",
					args: "<group> <device>",
					help: "Put a drained or disabled device back in service for a group",
					about: "Puts a drained or disabled device back in service for a route group, at the " +
						"priority it had.",
					run: cmdRouteGroupUndrain,
				},
				{
					name: "failover",
					args: "<group>",
					help: "Show or set how patient devices are before moving to another",
					about: "Shows how a device decides that the one carrying a group has failed, and " +
						"when it goes back. With flags, sets it.\n\n" +
						"The policy is replaced as a whole, so a field you do not name goes back to " +
						"its default. A command that would do that to a field somebody has set is " +
						"refused, and says which, unless --reset is given.",
					run: cmdRouteGroupFailover,
				},
			},
		},
		{
			name: "relay",
			help: "Take a relay out of service and put it back; needs MESHP_ADMIN_TOKEN",
			about: "The deployment's relays, which carry traffic between devices.\n\n" +
				"A relay belongs to the deployment rather than to an organisation, so no role " +
				"covers it and the credential 'meshp login' keeps is refused. These verbs need " +
				"MESHP_ADMIN_TOKEN set to the value meshp-control runs with. It is read for each " +
				"command and never stored.\n\n" +
				"They act on the control plane you signed in to, or the one --control-url names.",
			verbs: []command{
				{
					name: "list",
					help: "List the relays, whether each is up, and what it holds",
					about: "Lists this deployment's relays: whether each takes new sessions, whether it " +
						"is answering the control plane, and how many sessions it holds. For one that " +
						"has been drained or disabled it says whether it has emptied and can be " +
						"switched off.\n\n" +
						"\"unknown\" means the control plane has not heard from a relay, not that it is " +
						"down: it may be unreachable from there, or older than the question.",
					run: cmdRelayList,
				},
				{
					name: "drain",
					args: "<relay>",
					help: "Send a relay no new sessions; the ones it has carry on",
					about: "Stops sending a relay new sessions. The ones it has carry on, so nothing is " +
						"cut off. It empties as devices reconnect for their own reasons, and 'meshp " +
						"relay list' says when it has.",
					run: cmdRelayDrain,
				},
				{
					name: "disable",
					args: "<relay>",
					help: "Stop telling devices about a relay at all",
					about: "Stops telling devices about a relay. Anything still using it loses that path " +
						"the next time it reconnects. It asks first unless --yes is given.",
					run: cmdRelayDisable,
				},
				{
					name:  "enable",
					args:  "<relay>",
					help:  "Put a drained or disabled relay back in service",
					about: "Puts a drained or disabled relay back in service.",
					run:   cmdRelayEnable,
				},
			},
		},
		{
			name: "completion",
			help: "Print a script that completes meshp's commands in bash or zsh",
			about: "Prints a script that completes meshp's commands, and a noun's verbs, when you " +
				"press tab. It is generated from the same table as this help, so it offers what " +
				"this binary has: a command added in a later version completes once that version " +
				"prints the script.",
			verbs: []command{
				{
					name: "bash",
					help: "Print the completion script for bash",
					about: "Prints a bash script that completes meshp's commands, and a noun's verbs. " +
						"Load it into the shell you are in with:\n\n" +
						"  source <(meshp completion bash)\n\n" +
						"and into every shell by adding that line to ~/.bashrc. The bash macOS " +
						"ships, 3.2, cannot source from <(...); there, use:\n\n" +
						"  eval \"$(meshp completion bash)\"",
					run: cmdCompletionBash,
				},
				{
					name: "zsh",
					help: "Print the completion script for zsh",
					about: "Prints a zsh script that completes meshp's commands, and a noun's verbs, " +
						"with what each one does beside it. Load it by adding this to ~/.zshrc, " +
						"after the line that runs compinit:\n\n" +
						"  source <(meshp completion zsh)\n\n" +
						"Or save it as a file named _meshp in a directory on $fpath, and zsh loads " +
						"it the first time it is needed.",
					run: cmdCompletionZsh,
				},
			},
		},
	}
}

// errHelpShown is returned once help that was asked for has been printed. It is not a
// failure, and main exits zero on it.
var errHelpShown = errors.New("help shown")

// find looks a name up in one level of the table.
func find(cmds []command, name string) (command, bool) {
	for _, c := range cmds {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

// lookup finds a command by name.
func lookup(name string) (command, bool) { return find(commands, name) }

// resolve finds the command a flag set belongs to, from the name it was given: "meshp device
// list" is the verb list of the noun device.
func resolve(invocation string) (command, bool) {
	words := strings.Fields(strings.TrimPrefix(invocation, "meshp "))
	if len(words) == 0 {
		return command{}, false
	}
	c, ok := lookup(words[0])
	for _, w := range words[1:] {
		if !ok {
			break
		}
		c, ok = find(c.verbs, w)
	}
	return c, ok
}

// verbNames lists a noun's verbs in the order the table gives them.
func (c command) verbNames() []string {
	names := make([]string, 0, len(c.verbs))
	for _, v := range c.verbs {
		names = append(names, v.name)
	}
	return names
}

// synopsis is what follows the name wherever the command is listed.
func (c command) synopsis() string {
	if len(c.verbs) > 0 {
		return "<" + strings.Join(c.verbNames(), "|") + ">"
	}
	return c.args
}

// invocation is the name and its synopsis, as a list of commands shows it.
func (c command) invocation() string {
	if s := c.synopsis(); s != "" {
		return c.name + " " + s
	}
	return c.name
}

// orList joins names the way a sentence does: "list, revoke or forget".
func orList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// isHelp reports whether an argument in a verb's position is asking for help instead.
func isHelp(arg string) bool {
	switch arg {
	case "--help", "-help", "-h", "--h", "help":
		return true
	}
	return false
}

// dispatch runs what args name. A noun's verbs are chosen here, so that every noun answers
// --help, a missing verb and an unknown one the same way, and in words made from the table.
func dispatch(ctx context.Context, args []string) error {
	cmd, ok := lookup(args[0])
	if !ok {
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usageText())
	}
	if len(cmd.verbs) == 0 {
		return cmd.run(ctx, args[1:])
	}
	if len(args) < 2 {
		return fmt.Errorf("meshp %s takes a verb: %s\n  'meshp %s --help' says what each one does",
			cmd.name, orList(cmd.verbNames()), cmd.name)
	}
	if isHelp(args[1]) {
		fmt.Print(nounHelp(cmd))
		return errHelpShown
	}
	verb, ok := find(cmd.verbs, args[1])
	if !ok {
		return fmt.Errorf("unknown verb %q; meshp %s takes %s", args[1], cmd.name, orList(cmd.verbNames()))
	}
	return verb.run(ctx, args[2:])
}

// parseFlags parses flags that may appear before, after or among the positional
// arguments, and returns the positional ones.
//
// The standard library stops at the first non-flag argument, so `meshp join <token>
// --control-url ...` would leave every flag unparsed — and that is the order anyone
// would actually type, with the thing being acted on first. Rather than documenting
// an awkward order nobody will remember, each positional argument is consumed and
// parsing resumes after it.
//
// --help is answered here, for every command, from the table. Left to itself the flag package
// prints "Usage of meshp status:" and a bare list of flags, and then reports having been asked
// for help as an error — which is what `meshp status --help` did, exiting 1, before #65.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	// Silenced, so that a mistyped flag is reported once, by main, rather than also here with
	// the whole flag list after it.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	var positional []string
	for {
		err := fs.Parse(args)
		if errors.Is(err, flag.ErrHelp) {
			fmt.Print(leafHelp(fs))
			return nil, errHelpShown
		}
		if err != nil {
			return nil, fmt.Errorf("%w\n  '%s --help' lists the flags it takes", err, fs.Name())
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// usageError is what a command answers when its arguments are the wrong shape: its usage
// line, from the same table as its help, and where to read more.
func usageError(fs *flag.FlagSet) error {
	return fmt.Errorf("usage: %s\n  '%s --help' says what it does and lists its flags",
		usageLine(fs), fs.Name())
}

// usageLine is how a command is typed: its name, its arguments, and whether it has flags.
func usageLine(fs *flag.FlagSet) string {
	line := fs.Name()
	if c, ok := resolve(fs.Name()); ok && c.args != "" {
		line += " " + c.args
	}
	if hasFlags(fs) {
		line += " [flags]"
	}
	return line
}

func hasFlags(fs *flag.FlagSet) bool {
	found := false
	fs.VisitAll(func(*flag.Flag) { found = true })
	return found
}

// usageText renders the top-level help from the commands that exist.
func usageText() string {
	var b strings.Builder
	b.WriteString("meshp — private mesh networking\n\nUsage:\n  meshp <command> [flags]\n\nCommands:\n")
	rows := make([][2]string, 0, len(commands))
	for _, c := range commands {
		rows = append(rows, [2]string{c.invocation(), c.help})
	}
	flags := [][2]string{
		{"--version", "Print build information"},
		{"--help", "Show this help"},
	}
	// One width for both lists, so the flags line up under the commands.
	width := max(widest(rows), widest(flags))
	b.WriteString(columnsAt(rows, width))
	b.WriteString("\nFlags:\n")
	b.WriteString(columnsAt(flags, width))
	b.WriteString("\n'meshp <command> --help' says what a command does and lists its flags.\n")
	return b.String()
}

// nounHelp is what `meshp <noun> --help` prints: what the noun is about, and its verbs.
func nounHelp(c command) string {
	var b strings.Builder
	b.WriteString(wrap(c.about))
	fmt.Fprintf(&b, "\nUsage:\n  meshp %s <verb> [flags]\n\nVerbs:\n", c.name)
	rows := make([][2]string, 0, len(c.verbs))
	for _, v := range c.verbs {
		rows = append(rows, [2]string{v.invocation(), v.help})
	}
	b.WriteString(columns(rows))
	fmt.Fprintf(&b, "\n'meshp %s <verb> --help' says what a verb does and lists its flags.\n", c.name)
	return b.String()
}

// leafHelp is what `meshp <command> --help` prints: what it does, how it is typed, and the
// flags it takes.
func leafHelp(fs *flag.FlagSet) string {
	var b strings.Builder
	if c, ok := resolve(fs.Name()); ok {
		b.WriteString(wrap(c.about))
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Usage:\n  %s\n", usageLine(fs))
	if hasFlags(fs) {
		b.WriteString("\nFlags:\n")
		b.WriteString(flagList(fs))
	}
	return b.String()
}

// flagList renders a command's flags with two dashes, the way every message here writes them,
// rather than the single dash the flag package prints.
func flagList(fs *flag.FlagSet) string {
	var rows [][2]string
	fs.VisitAll(func(f *flag.Flag) {
		kind, usage := flag.UnquoteUsage(f)
		name := "--" + f.Name
		if kind != "" {
			name += " " + kind
		}
		if def := defaultOf(f); def != "" {
			usage += " (default " + def + ")"
		}
		rows = append(rows, [2]string{name, usage})
	})
	return columns(rows)
}

// defaultOf is a flag's default as it would be typed, or empty when the default is nothing
// worth saying: an empty string, or false.
func defaultOf(f *flag.Flag) string {
	getter, ok := f.Value.(flag.Getter)
	if !ok {
		return f.DefValue
	}
	switch v := getter.Get().(type) {
	case string:
		if f.DefValue == "" {
			return ""
		}
		return fmt.Sprintf("%q", f.DefValue)
	case bool:
		if !v {
			return ""
		}
	}
	return f.DefValue
}

// columnLimit is the widest a left-hand column gets.
const columnLimit = 36

// columns lays out a two-column list. The width comes from the widest thing being shown
// rather than a number chosen once, up to columnLimit. A row wider than that puts its
// description on the next line: sized to the widest row outright, one noun with nine verbs
// pushed every other description in the help off the edge of a terminal.
func columns(rows [][2]string) string { return columnsAt(rows, widest(rows)) }

func columnsAt(rows [][2]string, width int) string {
	var b strings.Builder
	for _, r := range rows {
		if len(r[0]) > width {
			fmt.Fprintf(&b, "  %s\n  %-*s  %s\n", r[0], width, "", r[1])
			continue
		}
		fmt.Fprintf(&b, "  %-*s  %s\n", width, r[0], r[1])
	}
	return b.String()
}

// widest is the width of the widest row that fits in columnLimit.
func widest(rows [][2]string) int {
	width := 0
	for _, r := range rows {
		if len(r[0]) <= columnLimit {
			width = max(width, len(r[0]))
		}
	}
	return width
}

// helpWidth is where prose in help is wrapped.
const helpWidth = 78

// wrap fills each paragraph of text to helpWidth. A paragraph whose first line is indented is
// laid out by hand — a list, or a command to type — and is printed as it stands.
func wrap(text string) string {
	var b strings.Builder
	for _, paragraph := range strings.Split(strings.TrimSpace(text), "\n\n") {
		if strings.HasPrefix(paragraph, " ") {
			b.WriteString(paragraph)
			b.WriteString("\n\n")
			continue
		}
		line := 0
		for _, word := range strings.Fields(paragraph) {
			// Runes rather than bytes, or a line holding a dash wraps early.
			n := utf8.RuneCountInString(word)
			if line > 0 && line+1+n > helpWidth {
				b.WriteString("\n")
				line = 0
			}
			if line > 0 {
				b.WriteString(" ")
				line++
			}
			b.WriteString(word)
			line += n
		}
		b.WriteString("\n\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}
