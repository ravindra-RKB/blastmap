# Hard decisions, explained

For somebody who has to explain the project, for example in an interview. Each one: the problem, the choice, and what it costs.

## 1. Why a graph, when linters exist?

A linter says "this action is not pinned". Everybody has a hundred of those, and they all look the same. The question that
decides what to fix first is what happens next. So an action, a package and a person are nodes, and the finding is the path
from them to something valuable. **Cost:** the graph must be right in every hop, so each edge carries its proof.

## 2. An attack does not follow the arrows

`job -> uses -> action` is a fact, but control flows backwards: whoever owns the action owns the job. And what you can do
next depends on what you already have. A job token can change code but not workflow files, a person with write access can do
both. So the search runs over pairs of *(node, level of access)*, with one table that says how each kind of edge moves an
attacker. Simple reachability would report paths that cannot happen. **Cost:** the table is security knowledge in
code. It is one table, and the SQL and the Go search both use it.

## 3. PostgreSQL instead of a graph database

Paths in a graph can be exponential. The trick is not a faster database but a smaller question: which states can be
reached? That is a recursive query with `UNION`, it visits each state once, and cycles end by themselves. The shortest paths are
computed in Go on the small result. A test compares the SQL answer with a search in memory on random graphs. **Cost:** no
query language for ad hoc questions.

## 4. "Confirmed" and "inferred"

GitHub shows the name of a secret, never what it opens. A tool that hides this will be wrong with great confidence. So each
edge says whether a file states it or whether we concluded it, and why. A path is confirmed only when each step is. The same
honesty applies to what could not be read. It gets a list of its own, because "no findings" and "could not look" are
different answers.

## 5. The database decides who may see what

The map of an organization is a plan for an attack. The usual way is a check in each handler, and one forgotten check is a
leak. Here all reads go through one SQL function that knows the viewer's repos, and foreign keys contain the organization,
so an edge cannot connect two of them. Findings are then computed per viewer. Computing them once and hiding fields would
leak through texts and scores. **Cost:** more work per request, softened by a cache that is shared by people with
exactly the same access.

## 6. Go extracts facts, Rego decides

Parsing expressions and following `needs` is hard to write in Rego and easy to get wrong. Judging facts is what Rego is good
at. So Go builds the graph, and rules are ten lines that anybody can write in the playground. User rules are hostile input.
OPA can limit time but not memory, so they run in a child process with an empty environment, a list of allowed functions,
and limits of the operating system.

## 7. The approval is bound to a hash

Between "this diff looks good" and "open the pull request" the world can change: a new commit, a moved tag. The server does
not store the proposal. It computes it again and continues only if the hash is the one that the person saw. And "never push to
the default branch" is not a check: the program has no code that changes an existing branch.

## 8. Two GitHub Apps

GitHub grants permissions per app. With one app, every organization would have to allow writing, even if it never uses the
fix button. The second app makes "read-only" a fact that GitHub enforces, not a promise. **Cost:** a second setup for people
who want fixes.

## 9. Webhooks are only a doorbell

The body of a webhook can be late, repeated or out of order. BlastMap checks the signature, remembers the delivery, and then
reads the current state from GitHub. So order does not matter, and a lost webhook is repaired by the next full sync. **Cost:**
some extra API requests.

## 10. npm packages are opened in a container and never run

Behaviour can be found by running a package, or by reading it. Running it shows more, but then the sandbox must be perfect.
BlastMap only reads. The archive is a stream into a container that has no network and no disk, so path tricks have nothing
to write to. A small scanner looks at tokens instead of a full parser, because a parser that stops at strange syntax is an
invitation to use strange syntax. **Cost:** clever code can hide from it. So the result is never called "safe".

## 11. False alarms are bugs

The first version was wrong in a third of its findings on a fresh set of public repos. Most of that came from a few wrong
assumptions, for example that a container image of the same company is "third party". They were fixed, and then the tool was tested
on a third set of repos that was not used for tuning. [EVALUATION.md](EVALUATION.md) has the numbers. Testing only on the
repos that you tuned with gives a beautiful and useless number.

## 12. What I would say is weak

The idea is a combination and not an invention, and a larger tool could add it. The organization part has met the
real GitHub only in a small test organization with 8 repos. Branch protection and cloud roles are missing, so some paths are too pessimistic and others end too early.
