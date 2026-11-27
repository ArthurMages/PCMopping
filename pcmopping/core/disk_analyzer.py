"""
PCMopping - Analyseur d'espace disque visuel (façon CCleaner Disk Analyzer / TreeSize)
Calcule l'arborescence pondérée des dossiers, la répartition par type de fichier
et le classement des fichiers les plus volumineux.
"""

import heapq
import os
import stat
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

_FILE_ATTR_REPARSE_POINT = 0x0400
_FILE_ATTR_OFFLINE = 0x1000
_FILE_ATTR_RECALL_ON_OPEN = 0x00040000
_FILE_ATTR_RECALL_ON_DATA_ACCESS = 0x00400000
_CLOUD_ONLY_MASK = _FILE_ATTR_OFFLINE | _FILE_ATTR_RECALL_ON_OPEN | _FILE_ATTR_RECALL_ON_DATA_ACCESS

TOP_LARGEST_LIMIT = 200

TYPE_GROUPS: Dict[str, Tuple[str, str, set]] = {
    "video": ("🎬 Vidéos", "#A855F7", {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm", ".flv", ".m4v", ".ts"}),
    "image": ("🖼️ Images & Photos", "#1D9BF0", {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".svg", ".raw", ".heic", ".ico", ".psd", ".tiff"}),
    "audio": ("🎵 Audio", "#22D3EE", {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a", ".wma", ".opus"}),
    "archive": ("🗜️ Archives & Images disque", "#FB923C", {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso", ".img", ".vhd", ".vhdx"}),
    "docs": ("📄 Documents", "#00BA7C", {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".txt", ".md", ".csv", ".rtf"}),
    "exec": ("⚙️ Programmes & Installateurs", "#F4212E", {".exe", ".msi", ".msix", ".dll", ".sys", ".bat", ".cmd", ".ps1"}),
    "code": ("💻 Code & Données", "#FFD400", {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".c", ".cpp", ".cs", ".go", ".rs", ".json", ".xml", ".sql", ".db", ".sqlite", ".html", ".css"}),
}


def classify_extension(ext: str) -> str:
    ext = ext.lower()
    for key, (_, _, exts) in TYPE_GROUPS.items():
        if ext in exts:
            return key
    return "other"


@dataclass(slots=True)
class FolderNode:
    path: str
    name: str
    total_size: int = 0
    own_size: int = 0
    file_count: int = 0
    dir_count: int = 0
    children: List["FolderNode"] = field(default_factory=list)


@dataclass(slots=True)
class LargeDiskFile:
    path: str
    size: int
    modified: float
    kind_key: str


class DiskAnalyzer:
    """Analyseur asynchrone d'occupation disque par dossier et par type."""

    def __init__(self):
        self.is_running: bool = False
        self.root_path: str = ""
        self.root_node: Optional[FolderNode] = None
        self.type_sizes: Dict[str, int] = defaultdict(int)
        self.type_counts: Dict[str, int] = defaultdict(int)
        self.top_files: List[LargeDiskFile] = []
        self.total_files: int = 0
        self.total_dirs: int = 0
        self.total_size: int = 0
        self.permission_skipped: int = 0
        self.current_path: str = ""
        self.duration_sec: float = 0.0
        self.was_cancelled: bool = False
        self._cancel = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self, root_path: str, max_depth: int = 20) -> None:
        if self.is_running:
            return
        norm_root = os.path.normpath(root_path)
        self.root_path = norm_root
        self.root_node = None
        self.type_sizes = defaultdict(int)
        self.type_counts = defaultdict(int)
        self.top_files = []
        self.total_files = 0
        self.total_dirs = 0
        self.total_size = 0
        self.permission_skipped = 0
        self.current_path = norm_root
        self.duration_sec = 0.0
        self.was_cancelled = False
        self._cancel.clear()
        self.is_running = True
        self._thread = threading.Thread(target=self._worker, args=(norm_root, max_depth), daemon=True)
        self._thread.start()

    def cancel(self) -> None:
        self._cancel.set()

    def _worker(self, root_path: str, max_depth: int) -> None:
        t0 = time.time()
        top_heap: List[Tuple[int, int, LargeDiskFile]] = []
        seq_counter = [0]
        try:
            node = self._walk(root_path, top_heap, seq_counter, depth=0, max_depth=max_depth)
            self._sort_tree(node)
            top_heap.sort(key=lambda item: (item[0], -item[1]), reverse=True)
            self.top_files = [item[2] for item in top_heap]
            self.root_node = node
            self.was_cancelled = self._cancel.is_set()
        finally:
            self.duration_sec = round(time.time() - t0, 2)
            self.is_running = False

    def _walk(
        self,
        path: str,
        top_heap: List[Tuple[int, int, LargeDiskFile]],
        seq_counter: List[int],
        depth: int,
        max_depth: int,
    ) -> FolderNode:
        name = os.path.basename(path.rstrip("\\/")) or path
        node = FolderNode(path=path, name=name)
        if self._cancel.is_set() or depth > max_depth:
            return node

        try:
            with os.scandir(path) as it:
                entries = list(it)
        except (PermissionError, OSError):
            self.permission_skipped += 1
            return node

        self.total_dirs += 1

        for entry in entries:
            if self._cancel.is_set():
                break
            try:
                st = entry.stat(follow_symlinks=False)
                attrs = getattr(st, "st_file_attributes", 0)
                if bool(attrs & _FILE_ATTR_REPARSE_POINT) or entry.is_symlink():
                    continue
                mode = st.st_mode
                if stat.S_ISDIR(mode):
                    lname = entry.name.lower()
                    if lname in ("$recycle.bin", "system volume information"):
                        continue
                    child = self._walk(entry.path, top_heap, seq_counter, depth + 1, max_depth)
                    node.total_size += child.total_size
                    node.file_count += child.file_count
                    node.dir_count += 1 + child.dir_count
                    if child.total_size > 0 or child.file_count > 0:
                        node.children.append(child)
                elif stat.S_ISREG(mode):
                    if attrs & _CLOUD_ONLY_MASK:
                        continue
                    sz = st.st_size
                    ext = os.path.splitext(entry.name)[1]
                    kind = classify_extension(ext)
                    self.type_sizes[kind] += sz
                    self.type_counts[kind] += 1
                    self.total_files += 1
                    self.total_size += sz
                    self.current_path = entry.path

                    node.own_size += sz
                    node.total_size += sz
                    node.file_count += 1

                    if len(top_heap) < TOP_LARGEST_LIMIT:
                        seq = seq_counter[0]
                        seq_counter[0] = seq + 1
                        heapq.heappush(
                            top_heap,
                            (
                                sz,
                                seq,
                                LargeDiskFile(
                                    path=entry.path,
                                    size=sz,
                                    modified=st.st_mtime,
                                    kind_key=kind,
                                ),
                            ),
                        )
                    elif sz > top_heap[0][0]:
                        seq = seq_counter[0]
                        seq_counter[0] = seq + 1
                        heapq.heapreplace(
                            top_heap,
                            (
                                sz,
                                seq,
                                LargeDiskFile(
                                    path=entry.path,
                                    size=sz,
                                    modified=st.st_mtime,
                                    kind_key=kind,
                                ),
                            ),
                        )
            except (PermissionError, OSError):
                self.permission_skipped += 1
                continue

        return node

    def _sort_tree(self, node: FolderNode) -> None:
        node.children.sort(key=lambda c: c.total_size, reverse=True)
        for child in node.children:
            self._sort_tree(child)
