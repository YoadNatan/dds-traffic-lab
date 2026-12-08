"""The data model exists twice (IDL for people and rtiddsgen, XML for the
runner). These tests keep the two in step, and load the XML with the real
Connext parser when rti.connext is installed."""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from conftest import have_rti

KIT = Path(__file__).resolve().parent.parent / "connext77"
IDL = KIT / "idl" / "GenericDemo.idl"
TYPES_XML = KIT / "xml" / "system_types.xml"

# IDL type -> XML type attribute
IDL_TO_XML = {"int32": "int32", "uint32": "uint32", "int64": "int64", "uint16": "uint16", "uint8": "uint8",
              "float": "float32", "double": "float64"}


def parse_idl(text: str) -> tuple[dict, dict]:
    """Enough of IDL for this file: enums and @final structs with plain members."""
    text = re.sub(r"//[^\n]*", "", text)
    enums = {m.group(1): [e.strip() for e in m.group(2).split(",") if e.strip()]
             for m in re.finditer(r"enum\s+(\w+)\s*\{([^}]*)\}", text)}
    structs = {}
    for m in re.finditer(r"(@\w+\s+)?struct\s+(\w+)\s*\{([^}]*)\}", text):
        members = []
        for line in m.group(3).split(";"):
            line = line.strip()
            if not line:
                continue
            key = line.startswith("@key")
            line = line.replace("@key", "").strip()
            typ, name = line.rsplit(None, 1)
            members.append({"name": name, "type": typ, "key": key})
        structs[m.group(2)] = {"annotation": (m.group(1) or "").strip(), "members": members}
    return enums, structs


def parse_types_xml(path: Path) -> tuple[dict, dict]:
    root = ET.parse(path).getroot()
    mod = root.find("types/module")
    assert mod is not None and mod.get("name") == "GenericDemo"
    enums = {e.get("name"): [x.get("name") for x in e.findall("enumerator")] for e in mod.findall("enum")}
    structs = {}
    for s in mod.findall("struct"):
        structs[s.get("name")] = {"extensibility": s.get("extensibility"),
                                  "members": [dict(m.attrib) for m in s.findall("member")]}
    return enums, structs


def test_idl_and_xml_types_agree():
    idl_enums, idl_structs = parse_idl(IDL.read_text(encoding="utf-8"))
    xml_enums, xml_structs = parse_types_xml(TYPES_XML)
    assert idl_enums == xml_enums
    assert set(idl_structs) == set(xml_structs) == {"UnitStatusSample", "CommandSample", "EntitySample"}
    for name, s in idl_structs.items():
        x = xml_structs[name]
        assert s["annotation"] == "@final" and x["extensibility"] == "final", name
        assert [m["name"] for m in s["members"]] == [m["name"] for m in x["members"]], name
        for im, xm in zip(s["members"], x["members"]):
            where = f"{name}.{im['name']}"
            assert im["key"] == (xm.get("key") == "true"), where
            t = im["type"]
            if t.startswith("string<"):
                assert xm["type"] == "string" and xm["stringMaxLength"] == t[7:-1], where
            elif t in idl_enums:
                assert xm["type"] == "nonBasic" and xm["nonBasicTypeName"] == f"GenericDemo::{t}", where
            else:
                assert xm["type"] == IDL_TO_XML[t], where


def test_every_sample_carries_the_measurement_fields():
    _, structs = parse_types_xml(TYPES_XML)
    for name, s in structs.items():
        names = [m["name"] for m in s["members"]]
        assert names[1:4] == ["source_id", "seq", "timestamp_ns"], name
        assert s["members"][0].get("key") == "true", name


@pytest.mark.skipif(not have_rti(), reason="rti.connext not installed")
def test_types_load_in_connext_and_have_the_expected_size():
    import rti.connextdds as dds
    prov = dds.QosProvider(str(TYPES_XML))
    sizes = {}
    for name in ("UnitStatusSample", "CommandSample", "EntitySample"):
        t = prov.type(f"GenericDemo::{name}")
        sample = dds.DynamicData(t)
        sizes[name] = len(sample.to_cdr_buffer()) - 4  # minus the encapsulation header
    # with empty strings; documented in connext77/README.md
    assert sizes == {"UnitStatusSample": 69, "CommandSample": 41, "EntitySample": 65}
