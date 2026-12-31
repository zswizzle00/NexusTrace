from flask import Blueprint, request, jsonify

cyberchef_api = Blueprint('cyberchef_api', __name__)

@cyberchef_api.route('/api/cyberchef/run', methods=['POST'])
def run_cyberchef():
    # silent=True: a missing or non-JSON body is the client's mistake, so it gets the
    # same JSON 400 as a body that parses to something other than an object, instead of
    # Flask's HTML 415/400 or, for a list or null, an AttributeError and a 500.
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Send a JSON object with "input" and "recipe".'}), 400

    # Echo only: the recipe is executed client-side in the CyberChef iframe.
    return jsonify({
        'input': data.get('input'),
        'recipe': data.get('recipe'),
    })
