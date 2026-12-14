
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class ApplicationUser:
    id: str
    username: str
    email: str
    is_active: bool = True
    email_confirmed: bool = False
    must_change_password: bool = True
    password_changed_at: datetime | None = None


class AdminController:
    def __init__(self, user_manager, role_manager):
        self.user_manager = user_manager
        self.role_manager = role_manager

    def create(self, username, email, password, role):
        if not self.role_manager.role_exists(role):
            return False

        user = ApplicationUser(
            id="",
            username=username.strip(),
            email=email.strip(),
            email_confirmed=True,
            is_active=True,
            must_change_password=True,
            password_changed_at=datetime.now(timezone.utc)
        )

        if not self.user_manager.create(user, password):
            return False

        if not self.user_manager.add_to_role(user, role):
            self.user_manager.delete(user)
            return False

        return True

    def delete(self, user_id, current_user_id):
        user = self.user_manager.find_by_id(user_id)

        if user is None:
            return False

        if user.id == current_user_id:
            return False

        roles = self.user_manager.get_roles(user)

        if "Administrator" in roles:
            admins = self.user_manager.get_users_in_role(
                "Administrator"
            )

            if len(admins) <= 1:
                return False

        return self.user_manager.delete(user)

    def toggle_block(self, user_id, current_user_id):
        user = self.user_manager.find_by_id(user_id)

        if user is None:
            return False

        if user.id == current_user_id:
            return False

        user.is_active = not user.is_active

        lockout_end = (
            datetime.max.replace(tzinfo=timezone.utc)
            if not user.is_active
            else None
        )

        if not self.user_manager.set_lockout_end_date(
            user, lockout_end
        ):
            return False

        self.user_manager.update_security_stamp(user)

        return True
