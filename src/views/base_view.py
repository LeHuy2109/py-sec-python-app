import customtkinter as ctk
from typing import Any


class BaseView:

    def __init__(self, app: ctk.CTk):
        self.app = app
        self.frame = None

    def clear(self):
        self.app.clear_main_area()

    def _create_page_header(self, parent: Any, title: str, subtitle: str | None = None):
        return self.app._create_page_header(parent, title, subtitle)

    def _create_card(self, parent: Any, title: str | None = None, **pack_kw):
        return self.app._create_card(parent, title, **pack_kw)

    def _create_action_row(self, parent: Any, buttons: list[dict[str, Any]]):
        return self.app._create_action_row(parent, buttons)
