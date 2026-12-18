import os
import shlex
import tempfile
import unittest

from offload import transport as t


class Transport(unittest.TestCase):
    def hosts(self, text):
        f = tempfile.NamedTemporaryFile("w", delete=False)
        self.addCleanup(os.unlink, f.name)
        with f:
            f.write(text)
        return f.name

    def test_finds_the_machine(self):
        hosts = self.hosts("# id relay user port vnc\nother 1.2.3.4 a 2223 5902\nmac 1.2.3.4 someone 2224 5903\n")
        self.assertEqual(t.find_host("mac", hosts), ("1.2.3.4", "someone", 2224))
        for machine in ("ma", "#", "missing"):
            with self.assertRaises(t.NoHost):
                t.find_host(machine, hosts)
        with self.assertRaises(t.NoHost):
            t.find_host("mac", hosts + ".missing")

    def test_unsafe_entries_are_refused(self):
        for entry in ("-oProxyCommand=x u 22", "1.2.3.4;id u 22", "1.2.3.4 -l 22", "1.2.3.4 $(id) 22",
                      "1.2.3.4 u 0", "1.2.3.4 u 99999", "1.2.3.4 u x"):
            with self.assertRaises(t.NoHost, msg=entry):
                t.find_host("mac", self.hosts("mac " + entry + " 5903\n"))

    def test_both_hops_are_strict_and_arguments_stay_separate(self):
        hosts = self.hosts("mac 1.2.3.4 someone 2224 5903\n")
        remote = ["printf", "%s", "a b", "$(id)", "it's", ""]
        argv = t.ssh_argv("mac", remote, hosts, "/keys/my key%h")
        proxy = next(a for a in argv if a.startswith("ProxyCommand="))[len("ProxyCommand="):]
        hop = shlex.split(proxy)
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "IdentitiesOnly=yes",
                       "ClearAllForwardings=yes"):
            self.assertIn(option, argv)
            self.assertIn(option, hop)
        self.assertEqual(hop[hop.index("-i") + 1], "/keys/my key%%h")  # ssh turns %% back into %
        self.assertEqual(hop[-3:], ["-W", "%h:%p", "offload@1.2.3.4"])
        self.assertEqual(argv[-4:-1], ["-p", "2224", "someone@localhost"])
        self.assertEqual(shlex.split(argv[-1]), remote)

    def test_only_a_forwarding_connection_forwards_and_only_one_loopback_port(self):
        hosts = self.hosts("mac 1.2.3.4 someone 2224 5903\n")
        plain = t.ssh_argv("mac", ["x"], hosts, "/k")
        self.assertNotIn("-R", plain)
        argv = t.ssh_argv("mac", ["x"], hosts, "/k", forward=54329)
        hop = shlex.split(next(a for a in argv if a.startswith("ProxyCommand="))[len("ProxyCommand="):])
        self.assertEqual(argv[argv.index("-R") + 1], "127.0.0.1:54329:127.0.0.1:54329")
        self.assertIn("ExitOnForwardFailure=yes", argv)
        self.assertNotIn("ClearAllForwardings=yes", argv)
        self.assertEqual(argv.count("-o"), plain.count("-o"))  # one option swapped for another
        for option in ("ClearAllForwardings=yes", "BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no"):
            self.assertIn(option, hop)  # the relay hop never forwards
        self.assertNotIn("-R", hop)
        for bad in (0, 22, 1023, 65536, "54329", True, 54329.0, -1):
            with self.assertRaises(t.NoHost, msg=repr(bad)):
                t.ssh_argv("mac", ["x"], hosts, "/k", forward=bad)


if __name__ == "__main__":
    unittest.main()
