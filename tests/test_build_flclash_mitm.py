import tempfile
import unittest
from collections import Counter
from pathlib import Path

from scripts.build_flclash_mitm import (
    abp_to_regex,
    canonical_badfilter_key,
    literal_host_anchor,
    classify_rule,
    parse_source,
    validate_compilation_yield,
    write_module,
    SOURCES,
)


class FilterParserTests(unittest.TestCase):
    def test_generated_module_filenames_use_txt_extension(self):
        self.assertEqual(
            [item[1] for item in SOURCES.values()],
            ["adblock_mitm_full.txt", "adblock_mitm_lite.txt"],
        )

    def classify(self, line):
        stats = Counter()
        result = classify_rule(line, stats)
        return result, stats

    def test_domain_anchor_uses_domain_suffix(self):
        result, _ = self.classify("||ads.example.com^")
        self.assertEqual(result, ("domain", "ads.example.com", False))

    def test_host_anchor_does_not_match_a_longer_host_suffix(self):
        import re
        expression = abp_to_regex("||example.com", False)
        self.assertIsNotNone(expression)
        compiled = re.compile(expression)
        self.assertIsNotNone(compiled.search("https://example.com/ads.js"))
        self.assertIsNone(compiled.search("https://example.com.attacker.invalid/ads.js"))

    def test_path_wildcards_are_translated(self):
        result, _ = self.classify("||cdn.example.com/banner/*")
        self.assertEqual(
            result,
            ("url", r"(?i)^https?://(?:[^/?#]+\.)*cdn\.example\.com/banner/.*", False),
        )

    def test_start_and_end_anchors_are_translated(self):
        result, _ = self.classify("|https://example.com/track|")
        self.assertEqual(result, ("url", r"(?i)^https://example\.com/track$", False))

    def test_regex_filter_is_preserved(self):
        result, _ = self.classify(r"/ads[0-9]+\.js/")
        self.assertEqual(result, ("url", r"(?i)ads[0-9]+\.js", False))

    def test_regex_counted_repetition_commas_are_preserved(self):
        result, _ = self.classify(r"/ad{1,3}script/")
        self.assertEqual(result, ("url", r"(?i)ad{1,3}script", False))

    def test_match_case_is_preserved(self):
        result, _ = self.classify("||ads.example.com/Banner^$match-case")
        self.assertEqual(
            result,
            ("url", r"^https?://(?:[^/?#]+\.)*ads\.example\.com/Banner(?:[^A-Za-z0-9_.%-]|$)", False),
        )

    def test_positive_single_method_modifier_is_translated(self):
        result, stats = self.classify("||ads.example.com^$method=POST")
        self.assertEqual(
            result,
            (
                "method",
                r"(?i)^https?://(?:[^/?#]+\.)*ads\.example\.com(?:[^A-Za-z0-9_.%-]|$)"
                + "\tPOST",
                False,
            ),
        )
        self.assertEqual(stats["context_modifier_rules_skipped"], 0)

    def test_method_alternatives_are_kept_as_a_single_exact_predicate(self):
        result, _ = self.classify("||ads.example.com^$method=GET|POST")
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "method")
        self.assertTrue(result[1].endswith("\tGET|POST"))

    def test_method_values_are_normalized_to_request_line_case(self):
        result, _ = self.classify("||ads.example.com^$method=post")
        self.assertTrue(result[1].endswith("\tPOST"))

    def test_negated_method_value_is_not_emitted_as_a_literal_method(self):
        result, stats = self.classify("||ads.example.com^$method=~get")
        self.assertIsNone(result)
        self.assertEqual(stats["unsupported_method_modifier"], 1)

    def test_resource_type_filters_use_decrypted_fetch_metadata(self):
        cases = {
            "script": "script",
            "image": "image",
            "stylesheet": "style",
            "font": "font",
            "object": "embed|object",
            "subdocument": "frame|iframe",
            "media": "audio|video",
            "document": "document",
        }
        for modifier, expected in cases.items():
            with self.subTest(modifier=modifier):
                result, stats = self.classify("||ads.example.com^$" + modifier)
                self.assertIsNotNone(result)
                self.assertEqual(result[0], "request_head")
                self.assertIn("Sec-Fetch-Dest", result[1])
                self.assertIn(expected, result[1])
                self.assertEqual(stats["resource_type_conditioned_rules_seen"], 1)

    def test_method_and_resource_type_are_combined_in_one_request_head_predicate(self):
        result, stats = self.classify("||ads.example.com^$script,method=post")
        self.assertEqual(result[0], "request_head")
        self.assertIn("POST", result[1])
        self.assertIn("Sec-Fetch-Dest", result[1])
        self.assertEqual(stats["method_and_type_conditioned_rules_seen"], 1)

    def test_unidentifiable_resource_types_are_skipped(self):
        for modifier in ("xmlhttprequest", "websocket", "webrtc", "ping", "popup", "other"):
            with self.subTest(modifier=modifier):
                result, stats = self.classify("||ads.example.com^$" + modifier)
                self.assertIsNone(result)
                self.assertEqual(stats["context_modifier_rules_skipped"], 1)

    def test_all_modifier_is_a_noop_but_negated_all_is_skipped(self):
        result, stats = self.classify("||ads.example.com^$all")
        self.assertEqual(result, ("domain", "ads.example.com", False))
        self.assertEqual(stats.get("context_modifier_rules_skipped", 0), 0)
        result, stats = self.classify("||ads.example.com^$~all")
        self.assertIsNone(result)
        self.assertEqual(stats["context_modifier_rules_skipped"], 1)
    def test_negated_or_invalid_method_modifier_is_skipped(self):
        for modifier in ("~method=POST", "method=bad method"):
            with self.subTest(modifier=modifier):
                result, stats = self.classify("||ads.example.com^$" + modifier)
                self.assertIsNone(result)
                self.assertEqual(stats["unsupported_method_modifier"], 1)

    def test_context_modifiers_are_skipped_instead_of_widened(self):
        result, stats = self.classify("||ads.example.com^$script,third-party")
        self.assertIsNone(result)
        self.assertEqual(stats["context_modifier_rules_skipped"], 1)
        self.assertEqual(stats.get("context_modifier_script_skipped", 0), 0)
        self.assertEqual(stats["context_modifier_third-party_skipped"], 1)

    def test_unknown_modifier_is_not_misread_as_url_text(self):
        result, stats = self.classify("||ads.example.com^$future-option")
        self.assertIsNone(result)
        self.assertEqual(stats["unsupported_option_suffix"], 1)

    def test_negated_numeric_party_aliases_are_parsed_as_context_modifiers(self):
        for option in ("~1p", "~3p"):
            with self.subTest(option=option):
                result, stats = self.classify("||ads.example.com^$" + option)
                self.assertIsNone(result)
                self.assertEqual(stats["context_modifier_rules_skipped"], 1)
                self.assertEqual(stats[f"context_modifier_{option[1:]}_skipped"], 1)

    def test_numeric_party_aliases_are_not_misclassified_as_unknown_suffixes(self):
        result, stats = self.classify("||ads.example.com^$3p")
        self.assertIsNone(result)
        self.assertEqual(stats["context_modifier_rules_skipped"], 1)
        self.assertEqual(stats["unsupported_option_suffix"], 0)

    def test_exception_and_cosmetic_rules_are_not_emitted(self):
        result, stats = self.classify("@@||allow.example.com^")
        self.assertIsNone(result)
        self.assertEqual(stats["exceptions"], 1)
        result, stats = self.classify("example.com##.ad")
        self.assertIsNone(result)
        self.assertEqual(stats["cosmetic"], 1)

    def test_lookaround_and_backreferences_are_rejected(self):
        self.assertIsNone(abp_to_regex("/foo(?=bar)/", False))
        self.assertIsNone(abp_to_regex(r"/(foo)\1/", False))

    def test_badfilter_normalizes_option_case_and_order(self):
        base = canonical_badfilter_key("||ads.example.com^", ["script", "third-party"])
        disabled = canonical_badfilter_key("||ads.example.com^", ["THIRD-PARTY", "SCRIPT", "BADFILTER"])
        self.assertEqual(base, disabled)

    def test_badfilter_disables_matching_entry(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "! Total rules: 4\n"
                "||disabled.example.com^\n"
                "||disabled.example.com^$BADFILTER\n"
                "||kept.example.com^\n"
                "||script.example.com^$SCRIPT\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("kept.example.com" in rules["domain"])
        self.assertFalse("disabled.example.com" in rules["domain"])
        self.assertTrue(any(r"script\.example\.com" in item for item in rules["request_head"]))
        self.assertEqual(report["disabled_by_badfilter"], 2)
    def test_exact_exceptions_use_identity_rewrites_and_preserve_priority(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||blocked.example.com^\n"
                "@@||blocked.example.com^\n"
                "||context.example.com^$script\n"
                "@@||context.example.com^\n"
                "||important.example.com^$important\n"
                "@@||important.example.com^$important\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertFalse("blocked.example.com" in rules["domain"])
        self.assertTrue(any(r"context\.example\.com" in item for item in rules["request_head"]))
        self.assertFalse("important.example.com" in rules["important_domain"])
        self.assertGreaterEqual(len(rules["exception"]), 1)
        self.assertGreaterEqual(len(rules["important_exception"]), 1)
        self.assertEqual(report["disabled_by_exact_exception"], 1)
        self.assertEqual(report["disabled_by_important_exception"], 1)
        self.assertEqual(report["exact_exception_keys"], 3)
    def test_path_scoped_exception_is_an_identity_rewrite_not_a_route_condition(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^\n"
                "@@||example.com/allowed\n"
                "||ads.other.net^\n"
                "@@||unrelated.example.org^\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("ads.example.com" in rules["domain"])
        self.assertTrue("ads.other.net" in rules["domain"])
        self.assertTrue(any(r"example\.com" in item and "allowed" in item for item in rules["exception"]))
        self.assertTrue(any(r"unrelated\.example\.org" in item for item in rules["exception"]))
        self.assertEqual(report["exception_rewrites_unique"], 2)
    def test_unanchored_exception_is_compiled_as_an_identity_rewrite(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^\n"
                "@@/generic-ad-regex/\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("ads.example.com" in rules["domain"])
        self.assertTrue(any("generic-ad-regex" in item for item in rules["exception"]))
        self.assertEqual(report["exception_rules_compiled_as_identity_rewrites"], 1)
    def test_untranslatable_context_exception_is_ignored_without_dropping_blockers(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^\n"
                "||ads.other.net^\n"
                "@@||example.com^$~3p\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("ads.example.com" in rules["domain"])
        self.assertTrue("ads.other.net" in rules["domain"])
        self.assertEqual(report["exceptions_ignored_untranslatable"], 1)
    def test_method_filter_survives_when_exception_is_translated(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^$method=POST\n"
                "@@||example.com/allowed\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["method"]), 1)
        self.assertEqual(len(rules["exception"]), 1)
        self.assertEqual(report["method_conditioned_rules_skipped_due_to_exception_overlap"], 0)
    def test_disjoint_resource_type_exception_is_kept_ahead_of_blocker(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^$script\n"
                "@@||ads.example.com^$image\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["request_head"]), 1)
        self.assertEqual(len(rules["exception"]), 1)
        self.assertEqual(report["request_head_rules_skipped_due_to_exception_overlap"], 0)
    def test_untranslatable_resource_type_exception_is_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^$script\n"
                "@@||ads.example.com^$xmlhttprequest\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["request_head"]), 1)
        self.assertEqual(len(rules["exception"]), 0)
        self.assertEqual(report["exceptions_ignored_untranslatable"], 1)
    def test_disjoint_path_exception_is_kept_ahead_of_typed_blocker(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com/ads^$script\n"
                "@@||ads.example.com/allow^$script\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["request_head"]), 1)
        self.assertEqual(len(rules["exception"]), 1)
        self.assertEqual(report["exceptions_ignored_untranslatable"], 0)
    def test_overlapping_path_exception_is_kept_ahead_of_typed_blocker(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com/ads^$script\n"
                "@@||ads.example.com/ads/allowed^$script\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["request_head"]), 1)
        self.assertEqual(len(rules["exception"]), 1)
    def test_disjoint_path_exception_does_not_drop_plain_blocker(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com/ads^\n"
                "@@||ads.example.com/allow^$domain=publisher.example\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue(any(r"ads\.example\.com/ads" in item for item in rules["url"]))
        self.assertEqual(report["exceptions_ignored_untranslatable"], 1)
    def test_same_resource_type_exception_precedes_typed_blocker(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^$script\n"
                "@@||ads.example.com^$script\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["request_head"]), 0)
        self.assertEqual(len(rules["exception"]), 1)
        self.assertEqual(report["disabled_by_exact_exception"], 1)
    def test_document_exception_is_ignored_not_narrowed_to_document_fetch_dest(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^$script\n"
                "@@||ads.example.com^$document\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["request_head"]), 1)
        self.assertEqual(len(rules["exception"]), 0)
        self.assertEqual(report["document_exception_rules_ignored"], 1)
    def test_wildcarded_exception_is_compiled_when_its_predicate_is_supported(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.other.net^$script\n"
                "@@||example.com*$script\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertEqual(len(rules["request_head"]), 1)
        self.assertEqual(len(rules["exception"]), 1)
        self.assertEqual(report["exceptions_ignored_untranslatable"], 0)
    def test_context_conditions_are_never_widened_into_unconditional_rules(self):
        for modifier in ("domain=publisher.example", "third-party", "~image", "xmlhttprequest"):
            with self.subTest(modifier=modifier):
                result, stats = self.classify("||ads.example.com^$" + modifier)
                self.assertIsNone(result)
                self.assertEqual(stats["context_modifier_rules_skipped"], 1)

    def test_hostless_block_regex_and_host_scoped_exception_are_separate_mitm_rules(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "/generic-ad-pattern/\n"
                "@@||example.com^\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue(any("generic-ad-pattern" in item for item in rules["url"]))
        self.assertEqual(len(rules["exception"]), 1)
    def test_large_exception_sets_are_linear_identity_rewrites(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            exceptions = "".join(
                f"@@||sub{index}.ads.example.com^\n"
                for index in range(100)
            )
            source.write_text(
                "||ads.example.com^\n"
                "||safe.other.net^\n"
                "/generic-ad-pattern/\n"
                "/another-generic-pattern/\n"
                + exceptions,
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("ads.example.com" in rules["domain"])
        self.assertTrue("safe.other.net" in rules["domain"])
        self.assertEqual(len(rules["exception"]), 100)
        self.assertLess(
            sum(len(rule) for bucket in rules.values() for rule in bucket),
            30000,
        )
    def test_context_free_exception_is_an_identity_url_rewrite(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^\n"
                "@@||example.com/allow\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("ads.example.com" in rules["domain"])
        self.assertTrue(any(r"example\.com" in item and "allow" in item for item in rules["exception"]))
        self.assertEqual(report["exception_rules_compiled_as_identity_rewrites"], 1)
    def test_normal_exception_does_not_override_an_important_block(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.com^$important\n"
                "@@||ads.example.com^\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("ads.example.com" in rules["important_domain"])
        self.assertEqual(report.get("disabled_by_important_exception", 0), 0)
        self.assertEqual(len(rules["exception"]), 1)
    def test_document_exception_is_ignored_without_poisoning_supported_blocks(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "filters.txt"
            source.write_text(
                "||ads.example.net^$important\n"
                "||ads.other.net^\n"
                "||publisher.example.com^\n"
                "@@||publisher.example.com^$document\n",
                encoding="utf-8",
            )
            rules, report = parse_source(source)
        self.assertTrue("ads.example.net" in rules["important_domain"])
        self.assertTrue("ads.other.net" in rules["domain"])
        self.assertTrue("publisher.example.com" in rules["domain"])
        self.assertEqual(report["document_exception_rules"], 1)
        self.assertEqual(report["document_exception_rules_ignored"], 1)
        self.assertEqual(report["exceptions_ignored_untranslatable"], 1)
    def test_writer_serializes_all_network_filters_in_mitm_url_rewrite(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "compiled.txt"
            rules = {
                "important_exception": set(),
                "exception": {r"(?i)^https?://allow\.example\.com(?:[/?#]|$)" + "\t" + ""},
                "important_domain": set(),
                "important_url": set(),
                "domain": {"ads.example.com"},
                "url": {r"(?i)ad{1,3}script"},
                "important_method": set(),
                "method": {r"(?i)^https?://ads\.example/" + "\t" + "POST"},
                "important_request_head": set(),
                "request_head": {
                    r"(?i)^https?://ads\.example/" + "\t" + r"(?im)^Sec-Fetch-Dest:[ \t]*(?:script)\r?$"
                },
            }
            write_module(
                output,
                "https://example.invalid/source.txt",
                "测试规则模块",
                {"generated": "test", "declared_rules": 2},
                "0" * 64,
                rules,
                {},
            )
            content = output.read_text(encoding="utf-8")
        self.assertIn("#!name=测试规则模块", content)
        self.assertIn("# 标题：测试规则模块", content)
        self.assertIn("# 说明：适用于 FlClash 的广告与跟踪请求拦截模块。", content)
        self.assertIn(
            "# 项目主页：https://github.com/REIJI007/AdBlock_Rule_For_Clash",
            content,
        )
        self.assertIn("# 开源协议：GPL-3.0；CC BY-NC-SA 4.0", content)
        self.assertRegex(
            content,
            r"# 生成时间（UTC）：\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",
        )
        self.assertIn(
            "# 规则数量：5 条（拦截规则 4 条；例外放行重写 1 条）",
            content,
        )
        self.assertIn("[URL Rewrite]", content)
        self.assertNotIn("\n[Rule]\n", content)
        self.assertIn(
            r'"(?i)^https?://(?:[^/?#]+\.)*(?:ads\.example\.com)(?:[^A-Za-z0-9_.%-]|$)" reject',
            content,
        )
        self.assertIn(
            r'"(?i)ad{1,3}script" reject',
            content,
        )
        self.assertIn(
            r'"(?i)^https?://ads\.example/" "(?i)^(?:POST)\s" url-and-header reject',
            content,
        )
        self.assertIn(
            r'"(?i)^https?://ads\.example/" "(?im)^Sec-Fetch-Dest:[ \t]*(?:script)\r?$" url-and-header reject',
            content,
        )
        self.assertIn(
            r'"(?i)^https?://allow\.example\.com(?:[/?#]|$)" "$0"',
            content,
        )
    def test_zero_rule_build_is_rejected_instead_of_publishing_empty_module(self):
        with self.assertRaisesRegex(RuntimeError, "zero effective blocking rules"):
            validate_compilation_yield(
                "full",
                {"supported_unique": 0, "document_exception_rules": 120},
            )

    def test_nonempty_semantic_build_is_allowed(self):
        validate_compilation_yield(
            "lite",
            {"supported_unique": 1, "document_exception_rules": 120},
        )

    def test_module_prioritizes_mitm_for_all_hosts(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "all_hosts.txt"
            rules = {
                "important_domain": set(),
                "important_url": set(),
                "domain": set(),
                "url": set(),
            }
            report = {}
            write_module(
                output,
                "https://example.invalid/source.txt",
                "Test all-host MITM",
                {"generated": "test", "declared_rules": 1},
                "0" * 64,
                rules,
                report,
            )
            content = output.read_text(encoding="utf-8")
        self.assertIn("\n[MITM]\nhostname = %INSERT% *\n", content)
        self.assertNotIn("hostname = %APPEND% *", content)
        self.assertEqual(report["mitm_hostname_scope"], "all hosts (insert-first)")


if __name__ == "__main__":
    unittest.main()
