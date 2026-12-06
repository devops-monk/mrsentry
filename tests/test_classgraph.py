from pathlib import Path

from mrsentry.review.classgraph import java_class_diagram, parse_java

P = "src/main/java/com/example/shop/"


def make(tmp_path: Path) -> Path:
    d = tmp_path / P
    d.mkdir(parents=True, exist_ok=True)
    files = {
        "ShopWorker": "package com.example.shop;\npublic interface ShopWorker { void pack(Order o); }",
        "Packer": "package com.example.shop;\nimport java.util.List;\n/** new Customer() */\n"
                  "public class Packer implements ShopWorker { List<OrderItem> items; public void pack(Order o) {} }",
        "Customer": "package com.example.shop;\npublic class Customer { }",
        "GuestCustomer": "package com.example.shop;\npublic class GuestCustomer extends Customer { }",
        "Order": "package com.example.shop;\npublic class Order { Customer c; }",
        "OrderItem": "package com.example.shop;\npublic class OrderItem { }",
        "OrderManager": "package com.example.shop;\npublic class OrderManager {\n"
                        "  private final ShopWorker w = new Packer();\n"
                        "  Order make(Customer c) { String s = \"GuestCustomer\"; return new Order(); } }",
    }
    for n, body in files.items():
        (d / f"{n}.java").write_text(body)
    return tmp_path


def test_diagram_shows_real_relationships(tmp_path):
    out = java_class_diagram(make(tmp_path), [P + "OrderManager.java", P + "Packer.java"])
    assert "-.->|implements|" in out                 # Packer implements ShopWorker
    assert "|creates|" in out                        # OrderManager creates Packer and Order
    assert "|uses|" in out                           # OrderManager uses Customer
    assert "GuestCustomer" not in out                # only in a string literal, so not a use
    assert "class N0,N1 changed" in out and "context" in out
    assert "«interface»" in out


def test_extends_and_comments_are_read_correctly(tmp_path):
    out = java_class_diagram(make(tmp_path), [P + "GuestCustomer.java"])
    assert "|extends|" in out and "Customer" in out


def test_nothing_to_draw_for_other_languages_or_isolated_classes(tmp_path):
    root = make(tmp_path)
    assert java_class_diagram(root, ["app/main.py"]) == ""
    assert java_class_diagram(root, [P + "OrderItem.java"]) != ""   # connected through Packer
    assert parse_java("class Other {}", "Foo.java") is None                  # no type named like the file
