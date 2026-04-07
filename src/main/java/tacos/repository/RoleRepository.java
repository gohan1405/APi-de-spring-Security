package tacos.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tacos.model.Role;

public interface RoleRepository extends JpaRepository<Role,Long> {
    Role findByName(String name );
}
