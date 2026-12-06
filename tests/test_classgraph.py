from pathlib import Path

from mrsentry.review.classgraph import class_diagram, java_class_diagram, parse_java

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


def put(root: Path, rel: str, body: str) -> None:
    f = root / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(body)


def test_typescript_classes_imports_and_generics(tmp_path):
    put(tmp_path, "src/repo.ts", "export interface OrderRepository { save(o: Order): void }\n"
                                 "export class Order {}\n")
    put(tmp_path, "src/sql.ts", "import { OrderRepository, Order } from './repo';\n"
                                "// new Ghost()\n"
                                "export class SqlRepository implements OrderRepository {\n"
                                "  items: Array<Order> = [];\n  save(o: Order) { const s = 'Ghost'; }\n}\n")
    put(tmp_path, "src/service.ts", "import { SqlRepository } from './sql';\n"
                                    "import { Base } from './base';\n"
                                    "export class OrderService extends Base {\n"
                                    "  private r = new SqlRepository();\n}\n")
    put(tmp_path, "src/base.ts", "export class Base {}\n")
    out = class_diagram(tmp_path, ["src/service.ts", "src/sql.ts"])
    assert "|extends|" in out and "|creates|" in out and "-.->|implements|" in out
    assert "«interface»" in out and "Ghost" not in out
    assert "Order<br/>" not in out and 'N' in out
    assert "|uses|" in out                              # SqlRepository uses Order through Array<Order>


def test_python_bases_imports_and_protocols(tmp_path):
    put(tmp_path, "shop/ports.py", "from typing import Protocol\n\n"
                                   "class OrderRepository(Protocol):\n    def save(self, o): ...\n")
    put(tmp_path, "shop/models.py", "class Order:\n    pass\n\nclass Customer:\n    pass\n\n"
                                    "class VipCustomer(Customer):\n    pass\n")
    put(tmp_path, "shop/sql.py", "from shop.ports import OrderRepository\nfrom .models import Order\n\n"
                                 "class SqlRepository(OrderRepository):\n"
                                 "    def save(self, o: Order):\n        return Order()\n")
    out = class_diagram(tmp_path, ["shop/sql.py", "shop/models.py"])
    assert "-.->|implements|" in out                    # subclassing a Protocol is implementing it
    assert "|extends|" in out                           # VipCustomer extends Customer
    assert "|creates|" in out                           # SqlRepository creates Order
    assert "«interface»" in out


def test_mixed_languages_and_missing_files(tmp_path):
    put(tmp_path, "a.py", "class A:\n    pass\n")
    assert class_diagram(tmp_path, ["a.py"]) == ""      # one class, nothing to connect
    assert class_diagram(tmp_path, ["notes.md"]) == ""
