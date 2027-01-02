# Turns the JSON report into the summary page of the job.
# Names in the report come from the pull request. Each one goes into a code
# span, where GitHub reads no Markdown, HTML, link or mention. Only a backtick
# ends a code span, only a pipe ends a table cell, and only a line break ends
# the row, so a name can hold none of the three.
def code($max):
  tostring | .[:$max + 1]
  | gsub("[\\p{C}\\p{Zl}\\p{Zp}]"; " ") | gsub("`"; "'") | gsub("\\|"; "¦") | gsub("^ +| +$"; "")
  | if length > $max then .[:$max] + "..." else . end
  | "`" + (if . == "" then "?" else . end) + "`";

def rank: {critical: 5, high: 4, medium: 3, low: 2, note: 1}[.] // 9;

def steps:
  [.entry.name, (.path // [])[].to.name] | map(code(80))
  | if length > 4 then .[:2] + ["..."] + .[-1:] else . end | join(" → ");

def count($one; $many): "\(length) \(if length == 1 then $one else $many end)";

100 as $rows
| (.findings // []) as $all
| [$all[] | select(.ignored == null)] as $open
| [$open[] | select((.severity | rank) >= ($fail | rank))] as $failing
| ([$open[] | select(.covered_by == null and (.severity != "note" or $fail == "note"))]
  | sort_by(-(.severity | rank))) as $shown
| "### BlastMap",
  "",
  (if $fail == "never" then "`fail-on` is `never`, so findings do not fail this check."
   elif ($failing | length) > 0 then "**Failed:** \($failing | count("finding"; "findings")) at or above `\($fail)`."
   else "No open finding at or above `\($fail)`." end),
  "",
  (if ($shown | length) > 0 then
    "| Severity | Rule | File | Line | Path |",
    "| --- | --- | --- | --- | --- |",
    ($shown[:$rows][] | "| \(.severity | code(10)) | \(.rule | code(60)) | \(.evidence[0].file // "" | code(200)) | \(.evidence[0].line // "" | code(10)) | \(steps) |"),
    ""
   else empty end),
  (if ($shown | length) > $rows then "The table shows the worst \($rows) of \($shown | length) findings.", "" else empty end),
  "Not in the table: \([$open[] | select(.severity == "note" and $fail != "note")] | count("note"; "notes")), \([$open[] | select(.covered_by != null and .severity != "note")] | count("finding"; "findings")) covered by another one, \([$all[] | select(.ignored != null)] | count("accepted finding"; "accepted findings")). \((.not_analyzed // []) | count("thing was"; "things were")) not analyzed. The log of the step has the details."
