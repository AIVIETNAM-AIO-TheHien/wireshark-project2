"""Regression tests for masked PDML False/True and unmasked DNS flags."""

from __future__ import annotations

import unittest

from wsproject.dns_analyzer import analyze_dns_packets
from wsproject.tshark import parse_pdml_bytes

_MASKED_DNS_PDML = b"""<?xml version="1.0" encoding="utf-8"?>
<pdml version="0">
  <packet>
    <proto name="frame">
      <field name="frame.number" show="1"/>
      <field name="frame.time_epoch" show="1700000000.000"/>
      <field name="frame.len" show="70"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="192.168.1.10"/>
      <field name="ip.dst" show="8.8.8.8"/>
      <field name="ip.hdr_len" show="20"/>
    </proto>
    <proto name="udp">
      <field name="udp.srcport" show="54321"/>
      <field name="udp.dstport" show="53"/>
      <field name="udp.length" show="36"/>
    </proto>
    <proto name="dns">
      <field name="dns.id" show="0x1234"/>
      <field name="dns.flags" show="0x0100" value="0100">
        <field name="dns.flags.response" show="False" value="" unmaskedvalue="0100"/>
        <field name="dns.flags.opcode" show="0" value="0" unmaskedvalue="0100"/>
        <field name="dns.flags.truncated" show="False" value="0100" unmaskedvalue="0100"/>
        <field name="dns.flags.recdesired" show="True" value="" unmaskedvalue="0100"/>
      </field>
      <field name="dns.count.queries" show="1"/>
      <field name="dns.count.answers" show="0"/>
      <field name="dns.count.auth_rr" show="0"/>
      <field name="dns.count.add_rr" show="0"/>
      <field name="" show="Queries">
        <field name="" show="example.com: type A, class IN">
          <field name="dns.qry.name" show="example.com"/>
          <field name="dns.qry.type" show="1"/>
          <field name="dns.qry.class" show="0x0001"/>
        </field>
      </field>
    </proto>
  </packet>
  <packet>
    <proto name="frame">
      <field name="frame.number" show="2"/>
      <field name="frame.time_epoch" show="1700000000.025"/>
      <field name="frame.len" show="86"/>
    </proto>
    <proto name="ip">
      <field name="ip.src" show="8.8.8.8"/>
      <field name="ip.dst" show="192.168.1.10"/>
      <field name="ip.hdr_len" show="20"/>
    </proto>
    <proto name="udp">
      <field name="udp.srcport" show="53"/>
      <field name="udp.dstport" show="54321"/>
      <field name="udp.length" show="52"/>
    </proto>
    <proto name="dns">
      <field name="dns.id" show="0x1234"/>
      <field name="dns.flags" show="0x8180" value="8180">
        <field name="dns.flags.response" show="True" value="1" unmaskedvalue="8180"/>
        <field name="dns.flags.opcode" show="0" value="0" unmaskedvalue="8180"/>
        <field name="dns.flags.authoritative" show="False" value="8180" unmaskedvalue="8180"/>
        <field name="dns.flags.truncated" show="False" value="" unmaskedvalue="8180"/>
        <field name="dns.flags.recdesired" show="True" value="8180" unmaskedvalue="8180"/>
        <field name="dns.flags.recavail" show="True" value="" unmaskedvalue="8180"/>
        <field name="dns.flags.rcode" show="0" value="0" unmaskedvalue="8180"/>
      </field>
      <field name="dns.count.queries" show="1"/>
      <field name="dns.count.answers" show="1"/>
      <field name="dns.count.auth_rr" show="0"/>
      <field name="dns.count.add_rr" show="0"/>
      <field name="" show="Queries">
        <field name="" show="example.com: type A, class IN">
          <field name="dns.qry.name" show="example.com"/>
          <field name="dns.qry.type" show="1"/>
          <field name="dns.qry.class" show="0x0001"/>
        </field>
      </field>
      <field name="" show="Answers">
        <field name="" show="example.com: type A, class IN, addr 93.184.216.34">
          <field name="dns.resp.name" show="example.com"/>
          <field name="dns.resp.type" show="1"/>
          <field name="dns.resp.class" show="0x0001"/>
          <field name="dns.resp.ttl" show="60"/>
          <field name="dns.resp.len" show="4"/>
          <field name="dns.a" show="93.184.216.34"/>
        </field>
      </field>
    </proto>
  </packet>
</pdml>
"""


class TestMaskedDnsFlagsRegression(unittest.TestCase):
    def test_get_int_honors_false_and_true_over_unmaskedvalue(self) -> None:
        packets = parse_pdml_bytes(_MASKED_DNS_PDML)
        query_dns = packets[0].get_outer_proto("dns")
        resp_dns = packets[1].get_outer_proto("dns")
        assert query_dns is not None and resp_dns is not None

        self.assertEqual(query_dns.get_int("dns.flags.response"), 0)
        self.assertEqual(query_dns.get_int("dns.flags.truncated"), 0)
        self.assertEqual(query_dns.get_int("dns.flags.recdesired"), 1)

        self.assertEqual(resp_dns.get_int("dns.flags.response"), 1)
        self.assertEqual(resp_dns.get_int("dns.flags.authoritative"), 0)
        self.assertEqual(resp_dns.get_int("dns.flags.truncated"), 0)
        self.assertEqual(resp_dns.get_int("dns.flags.recdesired"), 1)
        self.assertEqual(resp_dns.get_int("dns.flags.recavail"), 1)

    def test_dns_analyzer_does_not_leak_unmasked_flags_into_tc_or_qr(self) -> None:
        packets = parse_pdml_bytes(_MASKED_DNS_PDML)
        result = analyze_dns_packets(packets, query_name="example.com")
        exchanges = result["metrics"]["exchanges"]
        self.assertEqual(len(exchanges), 1)

        ex = exchanges[0]
        self.assertEqual(ex["query_frame"], 1)
        self.assertEqual(ex["response_frame"], 2)
        self.assertEqual(ex["query_flags"]["qr"], 0)
        self.assertEqual(ex["query_flags"]["tc"], 0)
        self.assertEqual(ex["query_flags"]["rd"], 1)
        self.assertEqual(ex["response_flags"]["qr"], 1)
        self.assertEqual(ex["response_flags"]["aa"], 0)
        self.assertEqual(ex["response_flags"]["tc"], 0)
        self.assertEqual(ex["response_flags"]["ra"], 1)
        self.assertEqual(ex["response_flags"]["rcode_name"], "NOERROR")
        self.assertEqual(result["metrics"]["udp_tc_to_tcp_retry"]["truncated_udp_response_count"], 0)


if __name__ == "__main__":
    unittest.main()
