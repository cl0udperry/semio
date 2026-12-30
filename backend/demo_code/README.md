# Sample files

These Python files are intentionally flawed examples. Keep them out of application code.

The [dashboard sample](../app/dashboard.py) uses their filenames in three synthetic findings. It runs without reading these files or contacting a model. The sample illustrates what a reviewer sees when the report contains a path and a line number but no source snippet.

For uploaded reports, Semio uses code included in the report itself. A path alone is insufficient to suggest a line replacement.
