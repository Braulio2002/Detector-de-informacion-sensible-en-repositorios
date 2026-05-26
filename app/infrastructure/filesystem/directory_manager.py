from pathlib import Path


class DirectoryManager:
    """
    Gestor del sistema de archivos local de la aplicación.
    Inicializa directorios base y archivos marcadores (.gitkeep) para garantizar la consistencia en el despliegue.
    """

    def ensure_directories_exist(self, entrada_dir: Path, salida_dir: Path) -> None:
        """
        Garantiza la creación de los directorios necesarios.
        Crea los placeholders .gitkeep para persistencia en repositorios.
        """
        # 1. Gestionar directorio de entrada
        entrada_dir.mkdir(parents=True, exist_ok=True)
        gitkeep_in = entrada_dir / ".gitkeep"
        if not gitkeep_in.exists():
            try:
                with open(gitkeep_in, "w", encoding="utf-8") as f:
                    f.write("# Keep directory tracked by Git\n")
            except OSError:
                pass

        # 2. Gestionar directorio de salida
        salida_dir.mkdir(parents=True, exist_ok=True)
        gitkeep_out = salida_dir / ".gitkeep"
        if not gitkeep_out.exists():
            try:
                with open(gitkeep_out, "w", encoding="utf-8") as f:
                    f.write("# Keep directory tracked by Git\n")
            except OSError:
                pass
