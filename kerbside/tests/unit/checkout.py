import os


def repo_root():
    """Return the repository root, or None outside a checkout.

    docs/, tools/ and the workflows are repository data, not package
    data, so no wheel contains them and a test which reads them has to
    find the checkout it is running from.
    """
    path = os.path.dirname(os.path.abspath(__file__))
    while path != '/':
        # os.path.exists, not os.path.isdir: in a git worktree .git is
        # a file holding a gitdir pointer, and this repository is
        # routinely developed in worktrees.
        if os.path.exists(os.path.join(path, '.git')):
            return path
        path = os.path.dirname(path)
    return None
