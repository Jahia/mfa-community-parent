package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeIteratorWrapper;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;

import javax.jcr.InvalidItemStateException;
import javax.jcr.ItemExistsException;
import javax.jcr.PathNotFoundException;
import javax.jcr.RepositoryException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A small in-memory tree of nodes behind a mocked session, for the code that walks and changes
 * folders. Changes are visible at once (no transient state), {@code save()} is counted, and a
 * number of saves can be set to fail as if another session had saved first.
 */
final class FakeJcr {

    final JCRSessionWrapper session = mock(JCRSessionWrapper.class);
    private final Map<String, Node> nodes = new TreeMap<>();
    int saves;
    int refreshes;
    int failingSaves;

    FakeJcr() throws RepositoryException {
        add(null, "", "rep:root");
        when(session.nodeExists(anyString())).thenAnswer(inv -> nodes.containsKey(norm(inv.getArgument(0))));
        when(session.getNode(anyString())).thenAnswer(inv -> node(inv.getArgument(0)).mock);
        doAnswer(inv -> {
            saves++;
            if (failingSaves > 0) {
                failingSaves--;
                throw new InvalidItemStateException("saved by another session");
            }
            return null;
        }).when(session).save();
        doAnswer(inv -> {
            refreshes++;
            return null;
        }).when(session).refresh(anyBoolean());
        doAnswer(inv -> {
            move(inv.getArgument(0), inv.getArgument(1));
            return null;
        }).when(session).move(anyString(), anyString());
    }

    /** Adds a node at {@code path}, with the parents that are missing, of type {@code type}. */
    JCRNodeWrapper create(String path, String type) throws RepositoryException {
        return create(path, type, "test:folder");
    }

    /** Adds a node at {@code path}, with the parents that are missing of type {@code parentType}. */
    JCRNodeWrapper create(String path, String type, String parentType) throws RepositoryException {
        String parent = parentOf(path);
        if (!nodes.containsKey(norm(parent))) {
            create(parent, parentType, parentType);
        }
        return add(nodes.get(norm(parent)), nameOf(path), type).mock;
    }

    boolean exists(String path) {
        return nodes.containsKey(norm(path));
    }

    List<String> childNames(String path) {
        return new ArrayList<>(node(path).children.keySet());
    }

    boolean aclBroken(String path) {
        return node(path).aclBroken;
    }

    Long longProperty(String path, String property) {
        Object value = node(path).properties.get(property);
        return value == null ? null : (Long) value;
    }

    List<String> paths() {
        return new ArrayList<>(nodes.keySet());
    }

    private Node node(String path) {
        Node node = nodes.get(norm(path));
        if (node == null) {
            throw new IllegalStateException(new PathNotFoundException(path));
        }
        return node;
    }

    private Node add(Node parent, String name, String type) throws RepositoryException {
        Node node = new Node(parent, name, type);
        if (parent != null) {
            if (parent.children.containsKey(name)) {
                throw new ItemExistsException(node.path);
            }
            parent.children.put(name, node);
        }
        nodes.put(node.path, node);
        return node;
    }

    private void remove(Node node) {
        for (Node child : new ArrayList<>(node.children.values())) {
            remove(child);
        }
        nodes.remove(node.path);
        if (node.parent != null) {
            node.parent.children.remove(node.name);
        }
    }

    private void move(String from, String to) throws RepositoryException {
        Node source = node(from);
        Node target = add(node(parentOf(to)), nameOf(to), source.type);
        target.properties.putAll(source.properties);
        remove(source);
    }

    private static String norm(String path) {
        return path.equals("/") ? "" : path;
    }

    private static String parentOf(String path) {
        return path.substring(0, path.lastIndexOf('/'));
    }

    private static String nameOf(String path) {
        return path.substring(path.lastIndexOf('/') + 1);
    }

    private final class Node {
        final Node parent;
        final String name;
        final String type;
        final String path;
        final Map<String, Node> children = new LinkedHashMap<>();
        final Map<String, Object> properties = new LinkedHashMap<>();
        boolean aclBroken;
        final JCRNodeWrapper mock = mock(JCRNodeWrapper.class);

        Node(Node parent, String name, String type) throws RepositoryException {
            this.parent = parent;
            this.name = name;
            this.type = type;
            this.path = parent == null ? "" : parent.path + "/" + name;
            when(mock.getPath()).thenReturn(path.isEmpty() ? "/" : path);
            when(mock.getName()).thenReturn(name);
            when(mock.isNodeType(anyString())).thenAnswer(inv -> type.equals(inv.getArgument(0)));
            when(mock.hasNode(anyString())).thenAnswer(inv -> children.containsKey(inv.getArgument(0)));
            when(mock.getNode(anyString())).thenAnswer(inv -> {
                Node child = children.get(inv.<String>getArgument(0));
                if (child == null) {
                    throw new PathNotFoundException(path + "/" + inv.getArgument(0));
                }
                return child.mock;
            });
            when(mock.addNode(anyString(), anyString()))
                    .thenAnswer(inv -> add(this, inv.getArgument(0), inv.getArgument(1)).mock);
            when(mock.getNodes()).thenAnswer(inv -> iterator(new ArrayList<>(children.values())));
            when(mock.hasNodes()).thenAnswer(inv -> !children.isEmpty());
            doAnswer(inv -> {
                if (!nodes.containsKey(path)) {
                    throw new InvalidItemStateException(path);
                }
                remove(this);
                return null;
            }).when(mock).remove();
            when(mock.hasProperty(anyString())).thenAnswer(inv -> properties.containsKey(inv.<String>getArgument(0)));
            when(mock.getProperty(anyString())).thenAnswer(inv -> {
                Object value = properties.get(inv.<String>getArgument(0));
                if (value == null) {
                    throw new PathNotFoundException(inv.<String>getArgument(0));
                }
                JCRPropertyWrapper property = mock(JCRPropertyWrapper.class);
                when(property.getLong()).thenReturn((Long) value);
                when(property.getString()).thenReturn(String.valueOf(value));
                return property;
            });
            when(mock.setProperty(anyString(), anyLong())).thenAnswer(inv -> {
                properties.put(inv.getArgument(0), inv.<Long>getArgument(1));
                return null;
            });
            when(mock.setProperty(anyString(), anyString())).thenAnswer(inv -> {
                properties.put(inv.getArgument(0), inv.getArgument(1));
                return null;
            });
            when(mock.setAclInheritanceBreak(anyBoolean())).thenAnswer(inv -> {
                aclBroken = inv.getArgument(0);
                return true;
            });
            when(mock.getAclInheritanceBreak()).thenAnswer(inv -> aclBroken);
        }
    }

    private static JCRNodeIteratorWrapper iterator(List<Node> list) {
        List<JCRNodeWrapper> mocks = new ArrayList<>();
        for (Node node : list) {
            mocks.add(node.mock);
        }
        JCRNodeIteratorWrapper it = mock(JCRNodeIteratorWrapper.class);
        when(it.iterator()).thenAnswer(inv -> mocks.iterator());
        java.util.Iterator<JCRNodeWrapper> cursor = mocks.iterator();
        when(it.hasNext()).thenAnswer(inv -> cursor.hasNext());
        when(it.nextNode()).thenAnswer(inv -> cursor.next());
        when(it.next()).thenAnswer(inv -> cursor.next());
        return it;
    }
}
