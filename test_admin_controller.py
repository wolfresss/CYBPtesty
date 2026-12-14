
from unittest.mock import Mock

from admin_controller import AdminController, ApplicationUser


def create_controller():
    user_manager = Mock()
    role_manager = Mock()

    controller = AdminController(
        user_manager,
        role_manager
    )

    return controller, user_manager, role_manager


# TEST 1: utworzenie użytkownika
def test_create_valid_user_creates_account_and_assigns_role():
    controller, user_manager, role_manager = create_controller()

    role_manager.role_exists.return_value = True
    user_manager.create.return_value = True
    user_manager.add_to_role.return_value = True

    result = controller.create(
        "  jan.kowalski  ",
        "  jan@example.com  ",
        "HasloTestowe123!",
        "Czytelnik"
    )

    assert result is True

    created_user = user_manager.create.call_args.args[0]

    assert created_user.username == "jan.kowalski"
    assert created_user.email == "jan@example.com"
    assert created_user.email_confirmed is True
    assert created_user.is_active is True
    assert created_user.must_change_password is True
    assert created_user.password_changed_at is not None

    user_manager.add_to_role.assert_called_once_with(
        created_user,
        "Czytelnik"
    )


# TEST 2: nie można usunąć ostatniego administratora
def test_delete_last_administrator_does_not_delete_account():
    controller, user_manager, role_manager = create_controller()

    admin = ApplicationUser(
        id="admin-1",
        username="admin",
        email="admin@example.com"
    )

    user_manager.find_by_id.return_value = admin
    user_manager.get_roles.return_value = ["Administrator"]
    user_manager.get_users_in_role.return_value = [admin]

    result = controller.delete(
        "admin-1",
        "another-user"
    )

    assert result is False

    user_manager.delete.assert_not_called()


# TEST 3: blokowanie konta
def test_toggle_block_active_user_blocks_account():
    controller, user_manager, role_manager = create_controller()

    user = ApplicationUser(
        id="user-1",
        username="jan",
        email="jan@example.com",
        is_active=True
    )

    user_manager.find_by_id.return_value = user
    user_manager.set_lockout_end_date.return_value = True

    result = controller.toggle_block(
        "user-1",
        "admin-1"
    )

    assert result is True
    assert user.is_active is False

    lockout_end = user_manager.set_lockout_end_date.call_args.args[1]

    assert lockout_end is not None

    user_manager.set_lockout_end_date.assert_called_once()
    user_manager.update_security_stamp.assert_called_once_with(user)


# TEST 4: administrator nie może usunąć własnego konta
def test_delete_current_user_does_not_delete_account():
    controller, user_manager, role_manager = create_controller()

    admin = ApplicationUser(
        id="admin-1",
        username="admin",
        email="admin@example.com"
    )

    user_manager.find_by_id.return_value = admin

    result = controller.delete(
        "admin-1",
        "admin-1"
    )

    assert result is False

    user_manager.delete.assert_not_called()
    user_manager.get_roles.assert_not_called()
