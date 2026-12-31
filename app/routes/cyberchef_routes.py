from flask import render_template, Blueprint, jsonify, request, redirect, url_for
import json
import os
import re
import logging

logger = logging.getLogger(__name__)

SAFE_FILENAME_PATTERN = re.compile(r'^[a-zA-Z0-9_-]{1,50}$')

# Anyone with a session can save a recipe, and every recipe is one shared file on disk.
# Uncapped, the 50 MB request limit let one visitor write 50 MB per request under
# unlimited names (verified: a 5 MB body was saved as-is), which fills the data volume.
MAX_RECIPE_BYTES = 64 * 1024
MAX_RECIPES = 200


def sanitize_filename(name):
    """Sanitize a filename to prevent path traversal. None if unusable."""
    name = os.path.basename(name)
    if name.endswith('.json'):
        name = name[:-5]
    name = name.lower().replace(' ', '_')
    if not SAFE_FILENAME_PATTERN.match(name):
        return None
    return name


def is_safe_path(base_dir, filepath):
    base_dir = os.path.realpath(base_dir)
    filepath = os.path.realpath(filepath)
    return filepath.startswith(base_dir + os.sep) or filepath == base_dir


def register_cyberchef_routes(app):
    cyberchef_bp = Blueprint('cyberchef_tab', __name__)

    recipes_dir = os.path.realpath(os.environ.get('NEXUSTRACE_RECIPES_DIR')
                                   or os.path.join(app.root_path, '..', 'data', 'cyberchef_recipes'))
    try:
        os.makedirs(recipes_dir, exist_ok=True)
    except PermissionError:
        # Non-fatal: the Docker build is expected to have created it.
        logger.warning(f"Could not create cyberchef recipes directory at {recipes_dir}")
    except Exception as e:
        logger.error(f"Unexpected error creating cyberchef recipes directory: {e}")

    @cyberchef_bp.route('/cyberchef', strict_slashes=False)
    def cyberchef_tab():
        return render_template('cyberchef_section.html')

    @cyberchef_bp.route('/api/cyberchef/recipes', methods=['GET'])
    def get_recipes():
        recipes = []
        try:
            for filename in os.listdir(recipes_dir):
                if filename.endswith('.json') and SAFE_FILENAME_PATTERN.match(filename[:-5]):
                    filepath = os.path.join(recipes_dir, filename)
                    if is_safe_path(recipes_dir, filepath):
                        with open(filepath, 'r') as f:
                            recipe = json.load(f)
                            recipes.append({
                                'name': recipe.get('name', filename[:-5]),
                                'description': recipe.get('description', ''),
                                'filename': filename
                            })
        except OSError as e:
            logger.error(f"Error reading recipes directory: {e}")
        return jsonify(recipes)

    @cyberchef_bp.route('/api/cyberchef/recipes', methods=['POST'])
    def save_recipe():
        if request.content_length is None or request.content_length > MAX_RECIPE_BYTES:
            return jsonify({'error': f'Recipe must be under {MAX_RECIPE_BYTES // 1024} KB'}), 413
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get('name'), str):
            return jsonify({'error': 'Recipe name is required'}), 400

        safe_name = sanitize_filename(data['name'])
        if not safe_name:
            return jsonify({'error': 'Invalid recipe name. Use only letters, numbers, underscores, and hyphens (max 50 chars)'}), 400

        filename = f"{safe_name}.json"
        filepath = os.path.join(recipes_dir, filename)

        if not is_safe_path(recipes_dir, filepath):
            logger.warning(f"Path traversal attempt blocked: {data['name']}")
            return jsonify({'error': 'Invalid recipe name'}), 400

        if not os.path.exists(filepath):
            try:
                count = sum(1 for name in os.listdir(recipes_dir) if name.endswith('.json'))
            except OSError:
                count = 0
            if count >= MAX_RECIPES:
                return jsonify({'error': 'The recipe store is full'}), 507

        try:
            with open(filepath, 'w') as f:
                json.dump(data, f, indent=2)
        except OSError as e:
            logger.error(f"Error saving recipe: {e}")
            return jsonify({'error': 'Failed to save recipe'}), 500

        return jsonify({'message': 'Recipe saved successfully', 'filename': filename})

    @cyberchef_bp.route('/api/cyberchef/recipes/<filename>', methods=['GET'])
    def load_recipe(filename):
        safe_name = sanitize_filename(filename)
        if not safe_name:
            return jsonify({'error': 'Invalid filename'}), 400

        filename = f"{safe_name}.json"
        filepath = os.path.join(recipes_dir, filename)

        if not is_safe_path(recipes_dir, filepath):
            logger.warning(f"Path traversal attempt blocked: {filename}")
            return jsonify({'error': 'Invalid filename'}), 400

        if not os.path.exists(filepath):
            return jsonify({'error': 'Recipe not found'}), 404

        try:
            with open(filepath, 'r') as f:
                recipe = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            logger.error(f"Error loading recipe: {e}")
            return jsonify({'error': 'Failed to load recipe'}), 500

        return jsonify(recipe)

    app.register_blueprint(cyberchef_bp)
