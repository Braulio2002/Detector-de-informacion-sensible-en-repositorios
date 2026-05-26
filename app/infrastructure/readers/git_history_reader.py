import re
from pathlib import Path
from typing import Generator, Tuple
from app.application.interfaces.git_history_reader_interface import GitHistoryReaderInterface

# Importación segura de git (opcional por si no estuviese en el sistema ejecutor)
try:
    import git
except ImportError:
    git = None


class GitHistoryReader(GitHistoryReaderInterface):
    """
    Lector de historial Git local.
    Analiza de forma pasiva los commits y parches diferenciales de cambios en el proyecto.
    """

    def is_git_repository(self, repo_path: Path) -> bool:
        """
        Determina si un directorio local es un repositorio Git válido.
        """
        if git is None:
            return False
        try:
            repo = git.Repo(repo_path)
            return not repo.bare
        except (git.exc.InvalidGitRepositoryError, git.exc.NoSuchPathError):
            return False

    def read_history(self, repo_path: Path) -> Generator[Tuple[str, str, int, str], None, None]:
        """
        Navega secuencialmente por el historial de commits. 
        Analiza las diferencias (diffs) de adición de código entre cada commit y su respectivo ancestro.

        Refactorizado para mantener una Complejidad Cognitiva mínima (< 5) mediante delegación.
        """
        if git is None or not self.is_git_repository(repo_path):
            return

        try:
            repo = git.Repo(repo_path)
            for commit in repo.iter_commits():
                if not commit.parents:
                    # Caso A: Primer Commit (no tiene padres)
                    yield from self._read_initial_commit(repo, commit)
                else:
                    # Caso B: Commit general (tiene al menos un ancestro directo)
                    yield from self._read_subsequent_commit(commit)
        except Exception:
            # Resiliencia total ante corrupciones del repositorio
            return

    def _read_initial_commit(self, repo: "git.Repo", commit: "git.Commit") -> Generator[Tuple[str, str, int, str], None, None]:
        """Extrae todas las líneas de archivos agregados en el commit inicial."""
        for file_path in commit.stats.files.keys():
            yield from self._read_commit_file_lines(repo, commit.hexsha, file_path)

    def _read_commit_file_lines(self, repo: "git.Repo", commit_hash: str, file_path: str) -> Generator[Tuple[str, str, int, str], None, None]:
        """Lee el contenido de un archivo en un commit específico de forma segura."""
        try:
            content = repo.git.show(f"{commit_hash}:{file_path}")
            for line_num, line in enumerate(content.splitlines(), 1):
                yield commit_hash, file_path, line_num, line
        except Exception:
            pass

    def _read_subsequent_commit(self, commit: "git.Commit") -> Generator[Tuple[str, str, int, str], None, None]:
        """Calcula las diferencias del commit actual respecto a su primer ancestro."""
        parents = commit.parents
        diffs = parents[0].diff(commit, create_patch=True)

        for diff in diffs:
            yield from self._process_diff(commit.hexsha, diff)

    def _process_diff(self, commit_hash: str, diff: "git.Diff") -> Generator[Tuple[str, str, int, str], None, None]:
        """Filtra y extrae de forma segura el texto diferencial de un objeto Diff."""
        if diff.deleted_file or not diff.diff:
            return

        file_name = diff.b_path or diff.a_path
        try:
            diff_text = diff.diff.decode("utf-8", errors="replace")
        except Exception:
            return

        yield from self._parse_diff_patch(commit_hash, file_name, diff_text)

    def _parse_diff_patch(self, commit_hash: str, file_name: str, diff_text: str) -> Generator[Tuple[str, str, int, str], None, None]:
        """Analiza la estructura de parches unificados de Git para extraer adiciones de líneas."""
        line_num = 0
        for line in diff_text.splitlines():
            # Línea de metadatos de rango (ej. @@ -1,4 +1,6 @@)
            if line.startswith("@@"):
                match = re.search(r"\+(\d+)", line)
                if match:
                    line_num = int(match.group(1)) - 1
            # Línea agregada
            elif line.startswith("+") and not line.startswith("+++"):
                line_num += 1
                yield commit_hash, file_name, line_num, line[1:]
            # Líneas de contexto neutrales
            elif not line.startswith("-") and not line.startswith("---"):
                line_num += 1
